#!/usr/bin/env bash
#
# Coleta de evidências do ataque ARP MITM para anexar ao trabalho.
#
# Captura, em três momentos (antes / durante / depois do ataque):
#   - a tabela ARP da VÍTIMA  (container arp-victim);
#   - a tabela ARP do SEU PC  (o host, que atua como gateway 172.28.0.1);
#   - um acesso da vítima à INTERNET (curl), provando que o MITM é transparente.
#
# Tudo é salvo em docs/evidencias/ já pronto para colar no relatório.
#
# Uso:
#   ./scripts/coletar_evidencias.sh [alvo-internet]
# Ex.:
#   ./scripts/coletar_evidencias.sh https://example.com
#
set -euo pipefail

cd "$(dirname "$0")/.."

OUT="docs/evidencias"
VITIMA="arp-victim"
ALVO="${1:-https://example.com}"

mkdir -p "$OUT"

arp_vitima() { docker compose exec -T "$VITIMA" ip neigh show; }
arp_host()   { ip neigh show | grep -E '172\.28\.' || echo "(sem entradas 172.28 na tabela do host)"; }
curl_vitima() {
    docker compose exec -T "$VITIMA" \
        curl -s -o /dev/null -w "HTTP %{http_code} em %{time_total}s\n" -I "$ALVO" \
        || echo "SEM ACESSO (curl falhou)"
}

coletar() {
    local fase="$1"
    echo "===== Fase: ${fase} ====="

    echo "-> Tabela ARP da vítima:"
    arp_vitima | tee "$OUT/${fase}_vitima_arp.txt"

    echo "-> Tabela ARP do seu PC (host/gateway):"
    arp_host | tee "$OUT/${fase}_host_arp.txt"

    echo "-> Acesso da vítima à internet (${ALVO}):"
    curl_vitima | tee "$OUT/${fase}_internet.txt"
    echo
}

echo "Alvo de internet para o teste: ${ALVO}"
echo

coletar "1-antes"

echo ">>> Agora, em OUTRO terminal, inicie o ataque:"
echo "    docker compose exec attacker python3 main.py -t 172.28.0.20 -g 172.28.0.1 --yes"
read -r -p "Quando o ataque estiver rodando, tecle ENTER para coletar 'durante'... " _
coletar "2-durante"

read -r -p "Agora PARE o ataque (Ctrl+C no outro terminal) e tecle ENTER para coletar 'depois'... " _
coletar "3-depois"

echo "Pronto. Evidências salvas em: $OUT/"
ls -1 "$OUT"
