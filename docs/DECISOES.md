# Decisões de projeto — ARP MITM didático

Este documento registra **por que** o projeto foi construído desta forma.
Para *como funciona* e *como rodar*, veja o [`README.md`](README.md); para a
apresentação, o [`ROTEIRO.md`](ROTEIRO.md).

> **Finalidade:** exclusivamente estudo e ensino, em laboratório isolado.
> Modalidade escolhida no enunciado: **b3 — Programação de Socket**.

---

## Enquadramento no enunciado

O professor pediu, para uma **dupla**, um trabalho de **15 minutos** contendo:

- **(a)** estudo do protocolo — aplicação, funcionamento e limitações;
- **(b)** um caso de uso em uma das modalidades: b1 Packet Tracer, b2 Wireshark
  ou **b3 Programação de Socket**.

**Modalidade escolhida: b3.** O enunciado define b3 como "executável que explore
problemas de segurança **ou** que implemente uma versão básica de geração de
pacotes/mensagens do protocolo". O projeto atende às duas alternativas: gera
frames ARP byte a byte **e** demonstra o envenenamento de cache.

**Resumo de 35 palavras para a planilha** (copiar exatamente):

> Estudaremos o ARP, que mapeia IPv4 em MAC na LAN, explicando requests, replies
> e cache. Em Python com raw sockets, implementaremos envenenamento para
> posicionar o atacante entre vítima e gateway, evidenciando a fragilidade do
> protocolo.

---

## Decisões em destaque

As duas decisões a seguir definem o caráter do trabalho e devem ser citadas na
apresentação.

### D1. Não usar Scapy (nem libpcap ou qualquer wrapper de pacotes)

**Decisão:** todo frame Ethernet e todo pacote ARP é montado e interpretado
byte a byte, à mão, com `struct.pack`/`struct.unpack` sobre *raw sockets*
(`socket.AF_PACKET` + `SOCK_RAW`). Nenhuma dependência Python externa.

**Por quê:**

- **O enunciado exige programação de socket de fato.** A modalidade b3 pede um
  executável que explore um problema de segurança *ou* implemente a geração
  básica de pacotes do protocolo. Usar Scapy terceirizaria justamente a parte
  que deveria ser demonstrada.
- **Valor didático.** Montar o pacote na mão obriga a entender o formato real
  do protocolo: que o `opcode` são 2 bytes, o IP são 4 bytes, o MAC são 6, e
  onde exatamente mora a mentira (`sha`/`spa`). O Scapy esconde tudo isso atrás
  de `ARP(op=2, psrc=...)`.
- **Transparência e reprodutibilidade.** Sem dependências externas, o projeto
  roda com o Python padrão da imagem `python:3.12-slim`, sem `pip install`.

**Consequência:** o módulo [`arp.py`](../arp.py) é todo o "codec" do protocolo —
ele não abre socket, só traduz endereços ↔ bytes, o que o torna fácil de testar
sem privilégios de rede.

### D2. Rede fechada localmente no Docker — para não envenenar a LAN real

**Decisão:** o laboratório roda inteiramente dentro de uma **bridge Docker
isolada** (`br-lab`, `172.28.0.0/16`), criada pelo [`docker-compose.yml`](../docker-compose.yml),
com os containers `attacker` (`.10`) e `victim` (`.20`). **Nunca** se usa
`--network host` nem se anexa os containers à rede física da máquina.

**Por quê:**

- **Contenção do ataque.** ARP spoofing afeta *qualquer* host do mesmo domínio
  de broadcast (L2). Se rodasse na rede real, o envenenamento atingiria máquinas
  de verdade — do apresentador, de colegas, da faculdade — interceptando
  tráfego alheio sem autorização. Dentro da bridge isolada, o efeito fica
  **contido** aos containers do lab e não vaza para a LAN física.
- **Legalidade e ética.** Interceptar tráfego de terceiros sem consentimento é
  ilegal (no Brasil, Marco Civil da Internet e Lei nº 12.737/2012). A rede
  fechada garante que a demonstração permaneça no terreno do estudo autorizado.
- **Reprodutibilidade e leveza.** `docker compose up -d --build` recria o mesmo
  ambiente em qualquer máquina Linux, mais leve e previsível que VMs. Containers
  numa bridge compartilham o mesmo domínio L2, então ARP e spoofing se comportam
  exatamente como numa LAN real — a demonstração é fiel, mas segura.

**Consequências reforçadas no código e nos docs:**

- O `main.py` imprime os IPs afetados e pede confirmação (`--yes` só a pula
  em ensaio).
- A restauração das tabelas ARP roda **sempre** (no `finally`, e sob
  `SIGINT`/`SIGTERM`), então nenhum host fica com a cache envenenada ao fim.
- O aviso "USE APENAS EM LABORATÓRIO PRÓPRIO E ISOLADO" aparece no `--help` e
  nos documentos.

---

## Demais decisões técnicas

| Decisão | Justificativa |
|---|---|
| **Linux + `AF_PACKET`/`SOCK_RAW`** | É a API que permite injetar e capturar frames Ethernet diretamente. Não há equivalente portátil no `socket` do Python para Windows/macOS. |
| **Encaminhamento feito no próprio script (Forwarder em Python)** | No Docker, `net.ipv4.ip_forward` é configuração do **host**; alterá-lo afetaria toda a máquina. Fazer o relay L2 no script reforça o uso de socket e evita efeito colateral. A opção `--kernel-forward` foi **removida**. |
| **Relay roteado por origem (vítima↔gateway)** | O `Forwarder` reescreve só os MACs e decide o próximo salto pela origem do frame: o que veio da vítima vai ao gateway (saída p/ internet), o que veio do gateway volta à vítima. É isso que mantém a vítima online e o MITM transparente. |
| **`NET_RAW` como única capability extra** | Sem modo promíscuo e sem `sysctl`, `NET_ADMIN` não é necessária. Menos privilégio, compose mais simples. |
| **Sniffer só com metadados/contadores** | `--show-http` foi **removido**: não há captura de payload, senhas ou cookies. Contar os pacotes já prova que o tráfego passou pelo atacante. |
| **`.pcap` opcional via `tcpdump`** | A captura é apoio visual para o Wireshark, não a modalidade escolhida. Usamos `tcpdump -w`; não há escritor de `.pcap` próprio. |
| **Envenenamento bidirecional** | É o coração do MITM: vítima e gateway passam a enxergar o MAC do atacante. |
| **`--dry-run` como única flag de modo passivo** | `--no-forward` foi fundido em `--dry-run` para evitar duplicidade. |

---

## Escopo

### Dentro do escopo (MVP)

- Craft e parse de Ethernet + ARP com `struct`.
- Descoberta de interface/IP/MAC/gateway.
- Resolução de MAC por ARP real.
- Envenenamento bidirecional contínuo, com restauração confiável.
- Forwarder em Python (relay L2) e Sniffer com contadores.
- Leitura da tabela ARP local (`/proc/net/arp`) para registro de evidências.
- Docker Compose + Dockerfile + documentação.
- Script de coleta de evidências (`scripts/coletar_evidencias.sh`).

### Opcional / extensões

- Captura `.pcap` com `tcpdump` para apoio no Wireshark.
- `--dry-run` para a parte teórica (envenena sem encaminhar).
- Servidor HTTP no host (`172.28.0.1:8000`) para uma demo offline determinística.

### Fora de escopo

- `--kernel-forward` e qualquer alteração de `sysctl`/`ip_forward`.
- `--show-http`, `--no-forward` e escritor de `.pcap` próprio.
- Captura de senhas, cookies ou qualquer dado sensível.
- Ataques contra DHCP, DNS, HTTPS ou **qualquer rede fora do lab isolado**.
- Suporte a Windows/macOS.
- Scapy, libpcap ou qualquer wrapper de pacotes (ver D1).

---

## Segurança e ética (resumo operacional)

- Executar **apenas** na bridge isolada do Compose; nunca `--network host`.
- Uso somente em ambiente próprio e com permissão; aviso no `--help` e nos docs.
- Confirmação explícita dos IPs afetados antes de atacar.
- Restauração automática mesmo em erro ou interrupção.

---

## Pendências conhecidas

- **Suíte de testes (`tests/`)**: a arquitetura foi desenhada para ser testável
  sem root (funções puras em `arp.py`/`netutils.py`, injeção de socket em
  `mitm.py`), mas a pasta `tests/` ainda não foi implementada. É o próximo item
  natural do projeto.
