# Roteiro de demonstração — ARP MITM com raw sockets

Roteiro prático para ensaio e apresentação (15 min), com captura de evidências para os alunos.
Uso **exclusivo** na bridge isolada criada pelo `docker compose`.

> Leia junto: [`README.md`](README.md) (teoria, arquitetura e execução) e
> [`DECISOES.md`](DECISOES.md) (por que sem Scapy e por que a rede é fechada).

> Os MACs são **gerados a cada criação da rede** (`docker compose down` + `up`),
> então aqui usamos placeholders: `<MAC-GATEWAY>`, `<MAC-ATACANTE>` e
> `<MAC-VITIMA>`. Descubra os valores reais com os comandos da seção 1 antes de
> gravar. Os saldos de `<id>` (`br-<id>`) também mudam.
>
> **Atenção ao copiar:** as linhas abaixo que começam com `#` ou `172.28...` são
> *saídas esperadas*, não comandos — não as cole no terminal.

| Papel | IP | MAC (placeholder) |
|---|---|---|
| gateway (interface `br-<id>` no host) | `172.28.0.1` | `<MAC-GATEWAY>` |
| atacante (`arp-attacker`) | `172.28.0.10` | `<MAC-ATACANTE>` |
| vítima (`arp-victim`) | `172.28.0.20` | `<MAC-VITIMA>` |

---

## 0. Quais janelas abrir

Abra **4 janelas no host** (a 5ª é opcional). Tudo é comandado de fora; só entre
no container para deixar a gravação mais legível.

| Janela | Onde | Papel |
|---|---|---|
| 1 | host | sobe o lab e mantém o servidor HTTP no gateway |
| 2 | `docker compose exec -it victim sh` | mostra a tabela da vítima e faz o `curl` |
| 3 | host | mostra a tabela do gateway (lado da rede) |
| 4 | `docker compose exec -it attacker sh` | executa `main.py`, mostra os contadores, faz a restauração |
| 5 (opcional) | vítima ou host | `tcpdump` ao vivo ou captura `.pcap` para o Wireshark |

---

## 1. Preparação (janela 1)

```bash
cd ~/codigos/man_in_the_mid_redes
mkdir -p ~/aula-arp
docker compose up -d --build

# confirme o nome da interface do gateway no host
BR=$(docker network inspect br-lab -f '{{.Id}}' | cut -c1-12)
echo "interface do gateway: br-$BR"
ip -br link show dev br-$BR     # MAC real do gateway: <MAC-GATEWAY>

# opcional: valida o código sem precisar de root/rede
python3 -m unittest discover -s tests -v

# servidor HTTP de apoio — deixe esta janela rodando
python3 -m http.server 8000 --bind 172.28.0.1
```

Esperado: `Serving HTTP on 172.28.0.1 port 8000 ...`. Todo `curl` da vítima
aparece aqui como `172.28.0.20 - - [...] "HEAD / HTTP/1.1" 200 -`.

> Se a variável `BR` já estiver definida em outra janela, refaça o `export`/atribuição
> nela. Ela não é compartilhada entre terminais.

---

## 2. Sequência ao vivo

### Passo A — estado normal (antes do ataque)

Janela 2:

```bash
docker compose exec -it victim sh
```

Dentro do container:

```sh
curl -I http://172.28.0.1:8000/     # 200 OK; popula a cache ARP
ip neigh show
```

Saída esperada:

```
172.28.0.1 dev eth0 lladdr <MAC-GATEWAY> REACHABLE
```

Janela 3 (host):

```bash
BR=$(docker network inspect br-lab -f '{{.Id}}' | cut -c1-12)
ip neigh show dev br-$BR
```

Saída esperada:

```
172.28.0.20 lladdr <MAC-VITIMA> REACHABLE
```

**Fala:** "Cada host guarda IP → MAC na cache. É essa tabela que será alterada."

### Passo B — iniciar o ataque (janela 4)

```bash
docker compose exec -it attacker sh
python3 main.py -t 172.28.0.20 -g 172.28.0.1 --yes
```

Saída esperada no início:

```
Resolvendo MACs em eth0 ...
  vítima : 172.28.0.20 -> <MAC-VITIMA>
  gateway: 172.28.0.1 -> <MAC-GATEWAY>

Atacante no meio. Ctrl+C para restaurar.

  captura: arp=6 ipv4=0 ipv6=0 outros=0 bytes=252 descartados=0
  captura: arp=12 ipv4=0 ipv6=0 outros=0 bytes=504 descartados=0
```

Não use `--duration`: com essa opção o programa **não imprime** os contadores
periódicos. Use Ctrl+C para encerrar.

### Passo C — provar o envenenamento (janelas 2 e 3)

Janela 2 (vítima), ainda dentro do `sh`:

```sh
ip neigh show
curl -I https://example.com         # prova principal: a vítima ainda acessa a INTERNET
curl -I http://172.28.0.1:8000/     # alternativa offline (servidor do host)
```

> A prova que o professor pediu é o acesso à **internet** mantido durante o
> ataque (`https://example.com` → 200). O servidor local no gateway é só a
> alternativa offline, caso a internet não esteja disponível na sala.

Saída esperada da tabela **durante** o ataque:

```
172.28.0.1 dev eth0 lladdr <MAC-ATACANTE> REACHABLE
172.28.0.10 dev eth0 lladdr <MAC-ATACANTE> STALE
```

A entrada do gateway agora aponta para o MAC do atacante. O `curl` continua
retornando 200 — a vítima não percebeu nada.

Janela 3 (host):

```bash
ip neigh show dev br-$BR
```

Saída esperada:

```
172.28.0.20 lladdr <MAC-ATACANTE> REACHABLE
172.28.0.10 lladdr <MAC-ATACANTE> STALE
```

A entrada da vítima **no gateway** também foi trocada: MITM bidirecional.
As entradas de `172.28.0.10` são o próprio atacante, não são envenenamento.

Janela 4: mostre os contadores subindo. O `arp` sobe ~6 a cada 2s (4 frames
forjados por ciclo + ARP legítimos); o `ipv4` e o `bytes` sobem quando o `curl` roda:

```
  captura: arp=76 ipv4=22 ipv6=1 outros=0 bytes=5346 descartados=3
```

Janela 1: mostre o log do servidor com os pedidos da vítima chegando ao gateway.

### Passo D — restaurar (sempre na janela 4)

Aperte **Ctrl+C** na janela do atacante. Saída esperada:

```
Restaurando tabelas ARP ...
Final: arp=... ipv4=... ipv6=... outros=... bytes=...
```

Se o Ctrl+C não chegar ao Python (a imagem não tem `pgrep`/`pkill`), envie
SIGTERM pelo host — o `main.py` trata o sinal e restaura da mesma forma:

```bash
PID=$(docker top arp-attacker -eo pid,cmd | awk '/python3 main.py/{print $1}')
[ -n "$PID" ] && sudo kill -TERM "$PID"
```

Em seguida, **antes de fechar as janelas**, confirme o "depois" nas janelas 2 e 3:

```sh
ip neigh show                       # janela 2: 172.28.0.1 -> <MAC-GATEWAY>
```

```bash
ip neigh show dev br-$BR            # janela 3: 172.28.0.20 -> <MAC-VITIMA>
```

---

## 3. Capturando para os alunos

### Opção 0 — script automático (mais rápido para o trabalho)

Gera, de uma vez, a tabela ARP da vítima e do **seu PC (host)** e o acesso da
vítima à internet, nas fases antes/durante/depois:

```bash
./scripts/coletar_evidencias.sh https://example.com
```

Os arquivos ficam em `docs/evidencias/`, prontos para colar no relatório. As
opções abaixo continuam úteis para a gravação ao vivo.

### Opção 1 — logs de texto com `script` (recomendado para a aula)

Inicie a gravação **antes** dos comandos em cada janela e finalize com `exit`:

```bash
# janela 1
script -q -f ~/aula-arp/00-servidor.txt -c "python3 -m http.server 8000 --bind 172.28.0.1"

# janelas 2 e 4 (script -> docker exec -> comandos -> exit -> exit)
script -q -f ~/aula-arp/02-vitima.txt
docker compose exec -it victim sh

script -q -f ~/aula-arp/04-atacante.txt
docker compose exec -it attacker sh

# janela 3
script -q -f ~/aula-arp/03-gateway.txt
```

Para um comando isolado, `tee` também funciona:

```bash
docker compose exec victim ip neigh show | tee -a ~/aula-arp/neigh-vitima.log
```

Os arquivos do `script` contêm códigos de terminal; abra com `less -R` ou limpe com:

```bash
col -b < ~/aula-arp/04-atacante.txt > ~/aula-arp/04-atacante-limpo.txt
```

### Opção 2 — screenshots

Capture cada janela em três momentos: **antes**, **durante**, **depois**.
Monte uma tabela lado a lado com os MACs reais (seção 2) — é o material mais
rápido de entender.

### Opção 3 — captura para Wireshark (janela 5)

Ver os replies forjados chegando em tempo real:

```bash
docker compose exec -it victim tcpdump -i eth0 -n arp
```

Salvar a captura (`-w` não imprime na tela; use outra janela):

```bash
docker compose exec -it victim tcpdump -i eth0 -w /tmp/arp-lab.pcap
# Ctrl+C para parar
docker cp arp-victim:/tmp/arp-lab.pcap ~/aula-arp/arp-lab.pcap
```

Abra no Wireshark com filtro `arp`. Para ver os dois lados do envenenamento,
capture na bridge do host: `sudo tcpdump -i br-$BR -w ~/aula-arp/arp-both.pcap`.

### Opção 4 — vídeo

`asciinema` (não instalado; `pip install asciinema`) grava só o terminal e gera
uma URL compartilhável. OBS ou o gravador de tela do desktop gravam as janelas
lado a lado. Ensaie a transição teoria → demo antes de gravar.

---

## 4. Encerramento do laboratório

```bash
# Ctrl+C no http.server (janela 1), depois no host:
docker compose down
```

---

## 5. Roteiro de fala (15 min)

| Tempo | Conteúdo | Onde olhar |
|---|---|---|
| 0–1 min | Como um host descobre o MAC do outro na LAN? Onde entra o ARP. | — |
| 1–5 min | Funcionamento: request broadcast, reply unicast, campos do frame, cache e envelhecimento, gratuitous/proxy ARP. Mostrar um frame em hex. | `arp.py` |
| 5–8 min | Aplicação e limitações: só IPv4, só LAN, sem autenticação; defesas (ARP estático, DHCP snooping, DAI, 802.1X); comparação com NDP/SEND. | `README.md` |
| 8–12 min | Implementação: `AF_PACKET`/`SOCK_RAW`, `struct.pack` do reply, threads de spoof/forward, restauração no `finally`. | `mitm.py`, `main.py` |
| 12–14 min | Demo ao vivo: passos A–D acima. | janelas 1–4 |
| 14–15 min | Conclusão e perguntas. | tabela antes/durante/depois |

**Fallback:** deixe os logs/screenshots e o `.pcap` pré-gravados caso Docker ou rede falhem.

---

## 6. Solução de problemas rápida

| Sintoma | Ação |
|---|---|
| `Permission denied` ao criar socket | conferir `cap_add: [NET_RAW]` no compose |
| `curl` falha durante o ataque | ataque entrou em `--dry-run` ou o forwarder não iniciou; checar contadores |
| Não acha a interface do gateway | `docker network inspect br-lab -f '{{.Id}}'` → use `br-<id>` |
| `pgrep`/`pkill: not found` | esperado nesta imagem; use `docker top` + `sudo kill -TERM` (seção 2) |
| Contadores não aparecem | `--duration` desliga a impressão; use Ctrl+C |
| `descartados=` sobe em transferências grandes | normal: frames agregados por GRO/GSO passam da MTU e são descartados. Fluxos pequenos (`curl -I`, DNS) seguem OK. Ver `README.md` §6.5 |
| Horários diferentes nos logs | container em UTC, host em BRT; não é erro |
| MACs diferentes dos desta tabela | rede recriada; recalibre com os comandos da seção 1 |
