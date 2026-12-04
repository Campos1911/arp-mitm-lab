# ARP MITM — laboratório didático com raw sockets

Demonstração de como funciona o **ARP** e como o envenenamento de cache
(*ARP spoofing*) permite um **Man-in-the-Middle** em uma LAN. Todo o tráfego é
gerado em Python com `socket.AF_PACKET` e `struct.pack` — **sem Scapy e sem
dependências externas**.

> ⚠️ **Uso exclusivo em laboratório isolado.** Rode apenas na rede criada pelo
> `docker compose` deste projeto, com permissão. Nunca em redes de terceiros.
> O script restaura as tabelas ARP automaticamente ao sair.

## O que o projeto faz

- Monta e interpreta frames Ethernet/ARP byte a byte (`arp.py`).
- Descobre interface, gateway e MACs via `/proc` e ARP (`netutils.py`).
- Envenena as caches da vítima e do gateway, encaminha o tráfego de forma
  transparente e restaura as tabelas ao final (`mitm.py`, `main.py`).
- Sobe um laboratório Docker com atacante (`172.28.0.10`) e vítima
  (`172.28.0.20`) em uma bridge isolada (`172.28.0.0/16`).

## Começando

```bash
docker compose up -d --build

# estado normal
docker compose exec victim ip neigh show

# ataque (Ctrl+C restaura; --duration encerra sozinho)
docker compose exec attacker python3 main.py \
    -t 172.28.0.20 -g 172.28.0.1 --yes
```

Durante o ataque, `ip neigh show` na vítima mostra o IP do gateway apontando
para o MAC do atacante, enquanto o acesso à internet continua funcionando.

## Documentação

| Documento | Conteúdo |
|---|---|
| [`docs/README.md`](docs/README.md) | Teoria do ARP, arquitetura, execução, especificação técnica e glossário. |
| [`docs/DECISOES.md`](docs/DECISOES.md) | Por que cada escolha foi feita; escopo e ética. |
| [`docs/ROTEIRO.md`](docs/ROTEIRO.md) | Roteiro de apresentação (15 min) e coleta de evidências. |

## Estrutura

```
arp.py                  codec de bytes Ethernet/ARP (não abre socket)
netutils.py             descoberta de interface/gateway e resolução de MAC
mitm.py                 ArpSpoofer, Forwarder, Sniffer e capture_loop
main.py                 CLI, validação, threads, sinais e restauração
scripts/                coleta automática de evidências
docs/                   documentação e evidências
Dockerfile              imagem Python + iproute2 + tcpdump + curl
docker-compose.yml      bridge isolada com atacante e vítima
```

## Licença

Distribuído sob a licença [MIT](LICENSE). O uso é permitido, mas este projeto
foi criado para fins **exclusivamente educacionais** e deve ser executado
apenas em laboratórios isolados e sob sua responsabilidade. O aviso ético no
topo deste README continua valendo.
