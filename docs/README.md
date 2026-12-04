# ARP MITM — laboratório didático com raw sockets

Demonstração de como funciona o **ARP** e como o envenenamento de cache permite
um **Man-in-the-Middle**. Todo o tráfego é gerado com `socket.AF_PACKET` e
`struct.pack`: **não há Scapy nem dependências Python externas** (ver
[`DECISOES.md`](DECISOES.md) → D1).

> **Aviso:** use somente na rede isolada de estudo criada pelo `docker compose`,
> com permissão. Nunca na rede real. O script restaura as tabelas ARP
> automaticamente ao sair (ver [`DECISOES.md`](DECISOES.md) → D2).

**Documentação do projeto:**

| Documento | Para quê |
|---|---|
| `README.md` (este) | Entender o ARP, a arquitetura e **rodar** o laboratório. |
| [`DECISOES.md`](DECISOES.md) | **Por que** cada escolha foi feita; escopo e ética. |
| [`ROTEIRO.md`](ROTEIRO.md) | **Apresentar** em 15 min e capturar evidências. |

**Índice:**

1. [A ideia em uma frase](#1-a-ideia-em-uma-frase)
2. [Teoria do ARP](#2-teoria-do-arp)
3. [Arquitetura e fluxo](#3-arquitetura-e-fluxo)
4. [Subindo o laboratório](#4-subindo-o-laboratório)
5. [Rodando a demonstração](#5-rodando-a-demonstração)
6. [Especificação técnica](#6-especificação-técnica)
7. [Glossário](#7-glossário)
8. [O que validar](#8-o-que-validar)
9. [Exercícios propostos](#9-exercícios-propostos)
10. [Solução de problemas](#10-solução-de-problemas)
11. [Mapa de arquivos](#11-mapa-de-arquivos)

---

## 1. A ideia em uma frase

O ARP traduz IPv4 em MAC dentro da LAN, mas **não autentica ninguém**: uma
resposta dizendo "o IP X pertence ao MAC Y" é aceita e entra na cache. O
atacante mente nos campos `spa`/`sha`, e vítima e gateway passam a guardar o
MAC dele. O `Forwarder` encaminha os frames para que ninguém perceba.

```mermaid
flowchart LR
    A["ARP resolve IPv4 para MAC na LAN"] --> B["A resposta nao e autenticada"]
    B --> C["Reply nao solicitado tambem e aceito"]
    C --> D["Atacante anuncia o IP de outro como se fosse seu"]
    D --> E["Vitima e gateway guardam o MAC do atacante na cache"]
    E --> F["Forwarder repassa os frames: MITM transparente"]
```

---

## 2. Teoria do ARP

**Funcionamento.** Numa rede Ethernet, os hosts se comunicam por MAC, não por
IP. Quando a vítima quer falar com `172.28.0.1`, ela pergunta em broadcast
*"quem tem 172.28.0.1?"* (ARP **request**, `opcode=1`); o dono responde em
unicast *"sou eu, MAC tal"* (ARP **reply**, `opcode=2`). O par IP→MAC é guardado
na **cache ARP** (tabela de vizinhos, `ip neigh`) por um tempo até envelhecer.

**Aplicação.** O ARP é o que torna possível todo tráfego IPv4 numa LAN: sem ele,
um host não sabe para qual placa física entregar o quadro.

**Limitações (o que este lab explora).**

- Só resolve **IPv4** e só dentro da **própria LAN** (não atravessa roteadores).
- **Não há autenticação**: qualquer host pode responder por qualquer IP.
- Muitos sistemas aceitam **replies não solicitados** (*gratuitous ARP*) e
  atualizam a cache com eles — é isso que permite o envenenamento.

**Defesas reais.** ARP estático, DHCP snooping, **Dynamic ARP Inspection (DAI)**
e 802.1X nos switches; no IPv6, o ARP é substituído pelo **NDP**, que pode ser
protegido com **SEND** (Secure Neighbor Discovery).

---

## 3. Arquitetura e fluxo

### 3.1 Quem faz o quê

As setas mostram quem chama quem. Repare que **`arp.py` não abre socket**: ele
só produz e interpreta bytes. Quem coloca esses bytes na rede é `main.py`, via
sockets `AF_PACKET`, e quem decide o conteúdo forjado é `mitm.py`.

```mermaid
flowchart TB
    subgraph ORQ["main.py - orquestracao"]
        CLI["argparse: -t, -g, -i, --dry-run, --duration"]
        RUN["run(): valida IPs, cria sockets, inicia threads"]
        SIG["SIGINT / SIGTERM seta stop_event"]
        FIN["finally: restore() e close()"]
        CLI --> RUN
        RUN --> SIG
        SIG --> FIN
    end

    subgraph DES["netutils.py - descoberta"]
        ROUTE["parse_default_route: le /proc/net/route"]
        IOC["get_mac / get_local_ip: ioctl"]
        RES["resolve_mac: envia request e espera reply"]
        ARPT["read_arp_table: le /proc/net/arp"]
        ROUTE --> RES
        IOC --> RES
    end

    subgraph CODEC["arp.py - codec de bytes"]
        CONV["mac_to_bytes / ip_to_bytes e inversos"]
        CRAFT["ethernet_header / arp_packet / build_arp_frame / build_arp_request"]
        PARSE["parse_ethertype / parse_arp / parse_ipv4"]
        CONV --> CRAFT
        CONV --> PARSE
    end

    subgraph ATAQ["mitm.py - ataque e encaminhamento"]
        SPOOF["ArpSpoofer: poison_frames / send_poison / run / restore"]
        CAP["capture_loop: recebe, contabiliza e encaminha"]
        FWD["Forwarder: relay L2 roteado por origem"]
        SNIFF["Sniffer: contadores por protocolo"]
        CAP --> SNIFF
        CAP --> FWD
    end

    SOCKA["socket AF_PACKET - ETH_P_ARP (0x0806)"]
    SOCKB["socket AF_PACKET - ETH_P_ALL (0x0003)"]

    RUN --> RES
    RUN --> ARPT
    RUN --> SOCKA
    RUN --> SOCKB
    RUN --> SPOOF
    RUN --> CAP
    RES --> SOCKA
    RES --> PARSE
    SPOOF --> CRAFT
    SPOOF --> SOCKA
    CAP --> PARSE
    FWD --> SOCKB
    FIN --> SPOOF
```

### 3.2 Filme do ataque — parte 1: descoberta

Antes de envenenar, o atacante precisa saber os MACs legítimos. Aqui o ARP é
usado da forma normal: request broadcast, reply unicast.

```mermaid
sequenceDiagram
    autonumber
    participant M as main.py
    participant N as netutils.py
    participant A as arp.py
    participant S as socket AF_PACKET
    participant V as vitima 172.28.0.20
    participant G as gateway 172.28.0.1

    M->>N: get_gateway_and_interface()
    N-->>M: iface eth0 e gateway 172.28.0.1
    M->>N: get_local_ip() e get_mac()
    N-->>M: 172.28.0.10 e MAC do atacante
    M->>S: cria socket ETH_P_ARP
    M->>N: resolve_mac(172.28.0.20)
    N->>A: build_arp_request()
    A-->>N: bytes do request
    N->>S: send(request broadcast)
    S->>V: quem tem 172.28.0.20, responde para 172.28.0.10
    V-->>S: reply com sha igual ao MAC real da vitima
    N->>S: recvfrom(frame)
    N->>A: parse_arp(frame)
    A-->>N: opcode 2 e sender_ip confere
    N-->>M: MAC real da vitima
    M->>N: resolve_mac(172.28.0.1)
    N-->>M: MAC real do gateway
    M->>S: cria socket ETH_P_ALL para captura
```

### 3.3 Filme do ataque — parte 2: envenenamento, travessia e restauração

```mermaid
sequenceDiagram
    autonumber
    participant M as main.py
    participant SP as ArpSpoofer
    participant A as arp.py
    participant S as socket AF_PACKET
    participant V as vitima
    participant G as gateway
    participant FW as Forwarder
    participant SN as Sniffer

    loop a cada 2s ate stop_event
        SP->>A: build_arp_frame para a vitima
        SP->>A: build_arp_frame para o gateway
        A-->>SP: 4 frames: reply e request para cada lado
        SP->>S: send dos 4 frames
        S->>V: gateway_ip agora aponta para o MAC do atacante
        S->>G: vitima_ip agora aponta para o MAC do atacante
        Note over V,G: caches atualizadas sem nenhuma autenticacao
    end

    V->>S: curl para a internet, com dst MAC do atacante
    S->>FW: frame IPv4 capturado (origem = MAC da vitima)
    FW->>SN: process(frame) conta o frame
    FW->>FW: origem=vitima -> proximo salto=gateway; IP intacto
    FW->>S: send com dst=gateway_mac, src=atacante
    S->>G: frame chega ao gateway real e segue para a internet
    G->>S: resposta volta com dst MAC do atacante
    S->>FW: frame de volta (origem = MAC do gateway)
    FW->>S: origem=gateway -> reenvia para a vitima
    Note over V: curl retorna 200, a vitima nao percebeu nada

    M->>SP: stop_event por Ctrl+C ou SIGTERM
    SP->>S: 5 replies legitimos em cada direcao
    Note over V,G: tabelas restauradas aos MACs originais
```

### 3.4 Anatomia do frame forjado

`arp.py` monta 14 bytes de Ethernet mais 28 bytes de ARP. A mentira está em
`spa` (IP anunciado) combinado com `sha` (MAC de quem envia).

```mermaid
flowchart LR
    F["FRAME: 42 bytes"] --> E["Ethernet 14 bytes<br/>dst 6 | src 6 | type 0x0806"]
    F --> P["ARP 28 bytes"]
    P --> H["htype 2 | ptype 2 | hlen 1 | plen 1 | opcode 2"]
    P --> Sh["sha 6 = MAC remetente<br/>spa 4 = IP remetente"]
    P --> T["tha 6 = MAC alvo<br/>tpa 4 = IP alvo"]
```

| Destinatário | `opcode` | `sha` (MAC que a cache guarda) | `spa` (IP reivindicado) | `tha` / `tpa` |
|---|---|---|---|---|
| Vítima | `2` (reply) e `1` (request gratuito) | MAC do atacante | IP do gateway | MAC / IP da vítima |
| Gateway | `2` (reply) e `1` (request gratuito) | MAC do atacante | IP da vítima | MAC / IP do gateway |

O request com `opcode=1` é um reforço: alguns sistemas aceitam melhor um
anúncio que parece ter sido solicitado. Enviar reply **e** request cobre os dois
comportamentos.

### 3.5 Estado da cache da vítima

É isso que `ip neigh show` mostra antes, durante e depois da aula.

```mermaid
stateDiagram-v2
    [*] --> Normal: 172.28.0.1 aponta para o MAC real do gateway
    Normal --> Envenenada: reply forjado com spa do gateway e sha do atacante
    Envenenada --> Envenenada: reforco a cada 2s vence o envelhecimento
    Envenenada --> Normal: restore envia 5 replies legitimos
    Normal --> [*]: sockets fechados
```

---

## 4. Subindo o laboratório

Requisitos: Linux com Docker Engine + Docker Compose (Docker Desktop não é
recomendado, pois adiciona uma camada de NAT dentro de uma VM).

```bash
docker compose up -d --build
```

Topologia criada (bridge isolada — ver [`DECISOES.md`](DECISOES.md) → D2):

| Host | IP | Papel |
|---|---|---|
| gateway (interface `br-<id>` no host) | `172.28.0.1` | roteador da rede / **seu PC** |
| `arp-attacker` | `172.28.0.10` | executa `main.py` |
| `arp-victim` | `172.28.0.20` | faz `curl` e observa a tabela |

```
                 host Linux (Docker)
        br-lab  172.28.0.1/16   <- gateway (seu PC)
             /                 \
     attacker .10            victim .20
   (roda o main.py)      (curl + ip neigh + tcpdump)
```

O **nome da rede** Docker é `br-lab`, mas a interface no host chama-se
`br-<id>` — descubra com `docker network inspect br-lab` ou
`ip -br addr | grep 172.28`.

Como a rede `lab` é uma bridge com NAT, os containers **já alcançam a internet**
pelo gateway `172.28.0.1`. É isso que vamos provar que continua funcionando
durante o ataque. Se preferir uma demo offline, suba um servidor HTTP no IP do
gateway:

```bash
python3 -m http.server 8000 --bind 172.28.0.1
```

---

## 5. Rodando a demonstração

```bash
# 1) estado normal
docker compose exec victim ip neigh show

# 2) ataque (Ctrl+C restaura; --duration encerra sozinho)
docker compose exec attacker python3 main.py \
    -t 172.28.0.20 -g 172.28.0.1 --yes

# 3) durante o ataque, em outros terminais:
docker compose exec victim ip neigh show
ip neigh show dev br-<id>
docker compose exec victim curl -I https://example.com   # continua retornando 200

# 4) opcional: captura para abrir no Wireshark
docker compose exec victim tcpdump -i eth0 -w /tmp/arp-lab.pcap
docker cp arp-victim:/tmp/arp-lab.pcap ./arp-lab.pcap
```

O que esperar:

- na vítima, `172.28.0.1` passa a ter o **MAC do atacante**;
- no host (seu PC), `172.28.0.20` passa a ter o **MAC do atacante**;
- o `curl` à internet continua retornando **200** (o tráfego está sendo
  encaminhado pelo atacante: o MITM é transparente);
- os contadores do sniffer aumentam;
- após `Ctrl+C`, os MACs originais voltam.

### 5.1 Coletando as evidências automaticamente

Para gerar as provas exigidas (tabela ARP do **seu PC** e da vítima + acesso à
internet mantido), use o script auxiliar, que captura tudo nas três fases:

```bash
./scripts/coletar_evidencias.sh https://example.com
```

Ele salva em `docs/evidencias/` os arquivos `*_vitima_arp.txt`, `*_host_arp.txt`
(a **tabela ARP do seu PC**) e `*_internet.txt` (o HTTP 200 da vítima) para
**antes**, **durante** e **depois** do ataque — prontos para colar no trabalho.
O próprio `main.py` também imprime a tabela ARP do atacante com os MACs reais no
início da execução.

---

## 6. Especificação técnica

### 6.1 Sockets

```python
# captura/injeção de todos os frames (ETH_P_ALL = 0x0003)
capture_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
capture_sock.bind((iface, 0))

# resolvedor/injetor de ARP (ETH_P_ARP = 0x0806)
arp_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
arp_sock.bind((iface, 0))
```

- Envio: `sock.send(frame)` — o kernel calcula o FCS do Ethernet.
- Recebimento: `sock.recvfrom(65535)`, com `settimeout` para nunca travar.
- O checksum IPv4 **não** é recalculado: o cabeçalho IP nunca é modificado,
  apenas os MACs do cabeçalho Ethernet.

### 6.2 Formatos dos pacotes

```python
# Ethernet: dst(6) | src(6) | ether_type(2)
struct.pack("!6s6sH", dst_mac, src_mac, ethertype)

# ARP: htype(2) | ptype(2) | hlen(1) | plen(1) | opcode(2)
#      sha(6) | spa(4) | tha(6) | tpa(4)
struct.pack("!HHBBH6s4s6s4s",
            1, 0x0800, 6, 4, opcode, sender_mac, sender_ip,
            target_mac, target_ip)
```

`opcode = 1` → request; `opcode = 2` → reply. Broadcast: `ff:ff:ff:ff:ff:ff`;
`tha` em requests: `00:00:00:00:00:00`.

### 6.3 Resolução de MAC (`netutils.resolve_mac`)

1. Ler `/proc/net/route`, achar a rota default (`00000000`) e converter o
   gateway de hexadecimal little-endian para decimal.
2. Montar um ARP request com `spa = attacker_ip`, `tpa = ip desejado`.
3. Enviar até 3 tentativas, com 1 s de timeout cada.
4. Aceitar só frames com `ethertype == ETH_P_ARP`, `opcode == 2` e
   `sender_ip == ip desejado`; retornar o `sha`.

### 6.4 Envenenamento (`mitm.ArpSpoofer`)

A cada **2 segundos**, enquanto `stop_event` não for setado, envia 4 frames:

| Vítima recebe | Gateway recebe |
|---|---|
| `gateway_ip → attacker_mac` (reply + request) | `victim_ip → attacker_mac` (reply + request) |

### 6.5 Forwarder — relay L2 roteado por origem (`mitm.Forwarder`)

Socket `ETH_P_ALL`. Para cada frame recebido:

1. se a origem é o **próprio atacante**, o frame é ignorado (não conta e não
   reenvia — evita loop e não infla os contadores);
2. se não for IPv4, é ignorado;
3. se a origem é o **MAC da vítima** → reenvia ao **gateway**;
4. se a origem é o **MAC do gateway** → reenvia à **vítima**;
5. em ambos os casos a origem Ethernet passa a ser o MAC do atacante e o
   **cabeçalho IP permanece intacto** (checksum IPv4 continua válido; o FCS
   do Ethernet é recalculado pelo kernel).

É esse roteamento por origem que mantém a vítima na internet: vítima → atacante
→ gateway → internet, e a resposta de volta pelo caminho inverso.

**Frames maiores que a MTU.** Em interfaces virtuais (veth do Docker) o kernel
pode entregar ao socket de captura "super-frames" agregados por GRO/GSO, maiores
que a MTU. Ao reenviá-los, `sock.send()` falha com `OSError: [Errno 90] Message
too long`. O `capture_loop` trata esse erro: **descarta o frame e segue** (conta
em `descartados=` no resumo), em vez de deixar a thread morrer. Fluxos pequenos
(`curl -I`, `ping`, DNS, páginas leves) passam normalmente; transferências
grandes podem travar nesses frames. Para encaminhar tudo, seria preciso desligar
o offload (`ethtool -K eth0 gro off gso off tso off`), o que exige a capability
`NET_ADMIN` — deliberadamente fora do escopo (ver [`DECISOES.md`](DECISOES.md)).

### 6.6 Sniffer (`mitm.Sniffer`)

Contadores por protocolo (ARP, IPv4, IPv6, outros) e bytes totais. **Sem leitura
de payload**: nada de HTTP, senhas ou cookies.

### 6.7 CLI

```
python3 main.py -t 172.28.0.20 -g 172.28.0.1 [opções]

  -i, --iface      interface (default: detectada via /proc/net/route)
  -t, --target     IP da vítima (obrigatório)
  -g, --gateway    IP do gateway (default: /proc/net/route)
      --dry-run    só envenena e mostra as tabelas, sem encaminhar tráfego
      --duration N para sozinho após N segundos (default: até Ctrl+C)
      --yes        pula a confirmação interativa
```

### 6.8 Restauração e falhas

- `try/finally` envolve todo o ataque; os handlers de `SIGINT`/`SIGTERM` setam
  o `threading.Event`.
- No `finally`, **sempre**: ~5 ARP replies legítimos em cada direção, `join` das
  threads e fechamento dos sockets.
- Mensagens claras para: falta de `CAP_NET_RAW`, interface inexistente, gateway
  fora da subnet e MAC não resolvido.

---

## 7. Glossário

| Termo | Significado |
|---|---|
| `AF_PACKET` | Família de socket do Linux que entrega frames Ethernet brutos. |
| `SOCK_RAW` | Sem processamento de protocolo pelo kernel: você monta o frame. |
| `ETH_P_ALL` (`0x0003`) | Captura todos os tipos de frame da interface. |
| `ETH_P_ARP` (`0x0806`) | Apenas frames ARP. |
| `ETH_P_IP` (`0x0800`) | Apenas IPv4. |
| `opcode` | `1` = request ("quem tem este IP?"); `2` = reply ("eu tenho"). |
| `sha` / `spa` | MAC e IP de quem envia. É aqui que o atacante mente. |
| `tha` / `tpa` | MAC e IP de quem recebe. |
| cache neighbor / ARP | Tabela IP → MAC de cada host. É o alvo do envenenamento. |
| FCS | CRC do Ethernet, calculado pelo kernel ao enviar o frame. |
| checksum IPv4 | Não muda: só os MACs são alterados no encaminhamento. |
| gratuitous ARP | ARP anunciando o próprio IP, usado para atualizar caches. |
| proxy ARP | Um roteador responde ARP por outro host; conceito vizinho do MITM. |

---

## 8. O que validar

Checklist de aceite da demonstração:

- [ ] Nenhuma dependência externa Python; `import scapy` não existe no projeto.
- [ ] `ip neigh show` na vítima mostra `172.28.0.1 → MAC do attacker` durante o ataque.
- [ ] `ip neigh show` no host mostra `172.28.0.20 → MAC do attacker` durante o ataque.
- [ ] `curl -I https://example.com` na vítima retorna 200 durante o ataque.
- [ ] Os contadores do sniffer aumentam enquanto o `curl` roda.
- [ ] Após `Ctrl+C`, ambas as tabelas voltam aos MACs originais em poucos segundos.
- [ ] `tcpdump -w` gera um `.pcap` abrível no Wireshark (quando usado).
- [ ] O lab sobe com um único `docker compose up -d --build`.

> A suíte de testes unitários (`tests/`) ainda é uma pendência — ver
> [`DECISOES.md`](DECISOES.md) → Pendências conhecidas.

---

## 9. Exercícios propostos

1. Troque `opcode=2` por `opcode=1` em `ArpSpoofer.poison_frames` e observe se o
   efeito na cache continua igual (leia "gratuitous ARP" no glossário).
2. Na vítima, adicione uma entrada estática
   (`ip neigh add 172.28.0.1 lladdr <MAC real> dev eth0`) e rode o ataque.
   Por que o envenenamento falha?
3. Altere `interval` de `2.0` para `0.2` no `ArpSpoofer` e compare o tráfego ARP
   no `tcpdump`. Qual o custo de um intervalo tão pequeno?
4. Pause o ataque (`Ctrl+C`) e rode `ip neigh show` imediatamente. Por que a
   volta ao MAC original é rápida? (pense nos 5 replies de `restore`).
5. Abra o `.pcap` no Wireshark e compare um reply legítimo com um forjado. Quais
   campos diferem? Por que o IP checksum não aparece errado?
6. Como o IPv6 evitaria esse problema específico? Pesquise NDP e SEND.

---

## 10. Solução de problemas

| Sintoma | Causa provável | Ação |
|---|---|---|
| `Permission denied` ao criar o socket | Falta `CAP_NET_RAW` | Conferir `cap_add: [NET_RAW]` no compose e root no container. |
| `curl` falha durante o ataque | Forwarder não iniciou / rodou em `--dry-run` | Rodar sem `--dry-run` e checar os contadores. |
| `não foi possível resolver o MAC` | Vítima/gateway fora da rede ou firewall | Conferir IPs e se os containers estão na rede `br-lab`. |
| Interface não é `eth0` | Nome diferente no seu Docker | Passar `-i <iface>` explicitamente. |
| Não acha a interface do gateway no host | — | `docker network inspect br-lab -f '{{.Id}}'` → use `br-<id>`. |
| `pgrep`/`pkill: not found` | Esperado nesta imagem slim | Use `docker top` + `sudo kill -TERM` (ver `ROTEIRO.md`). |
| Contadores não aparecem | `--duration` desliga a impressão periódica | Use `Ctrl+C` em vez de `--duration`. |

---

## 11. Mapa de arquivos

Os documentos Markdown ficam em `docs/`; o código, o `Dockerfile` e o
`docker-compose.yml` ficam na raiz.

| Arquivo | O que faz | Símbolos-chave |
|---|---|---|
| `arp.py` | Converte endereços em bytes e monta/lê frames Ethernet e ARP. **Não abre socket.** | `mac_to_bytes`, `ip_to_bytes`, `ethernet_header`, `build_arp_frame`, `build_arp_request`, `parse_arp`, `parse_ethertype` |
| `netutils.py` | Descobre interface, gateway, IP e MAC; resolve MAC por ARP; lê a tabela ARP. | `parse_default_route`, `get_mac`, `get_local_ip`, `resolve_mac`, `read_arp_table` |
| `mitm.py` | Envenena, encaminha (relay L2), conta pacotes e restaura. | `ArpSpoofer`, `Forwarder`, `Sniffer`, `capture_loop` |
| `main.py` | Costura tudo: CLI, validação, sockets, sinais, threads e `try/finally`. | `build_parser`, `validate_addresses`, `print_arp_table`, `run` |
| `scripts/coletar_evidencias.sh` | Captura tabelas ARP (vítima + host) e o acesso à internet nas 3 fases. | — |
| `Dockerfile` | Imagem Python com `iproute2`, `tcpdump` e `curl`. | — |
| `docker-compose.yml` | Bridge `br-lab` isolada, atacante `.10` e vítima `.20`, com `NET_RAW`. | — |
| `docs/README.md` | Este guia: teoria, arquitetura, execução, spec, glossário. | — |
| `docs/DECISOES.md` | Decisões de projeto, escopo e ética. | — |
| `docs/ROTEIRO.md` | Apresentação de 15 min e captura de evidências. | — |

**O que o laboratório prova:** ARP funciona por confiança implícita, sem
autenticação e limitado à LAN. Por isso uma entrada falsificada altera o caminho
do tráfego — e por isso existem defesas como ARP estático, DHCP snooping,
Dynamic ARP Inspection e, no IPv6, NDP/SEND.
