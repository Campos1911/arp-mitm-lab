"""Descoberta de rede e resolução de MAC por ARP.

As funções puras (parse_default_route, same_subnet, resolve_mac com um socket
injetado) são testadas sem privilégios. As funções de ioctl só são chamadas em
tempo de execução, dentro do container.
"""

from __future__ import annotations

import fcntl
import ipaddress
import socket
import struct
from pathlib import Path

import arp

SIOCGIFHWADDR = 0x8927
SIOCGIFADDR = 0x8915


class NetworkError(RuntimeError):
    """Falha ao descobrir ou resolver endereços da rede."""


def parse_default_route(line: str) -> tuple[str, str] | None:
    """Converte uma linha de /proc/net/route em (iface, gateway).

    O gateway vem em hexadecimal little-endian: 01001CAC -> 172.28.0.1.
    """
    parts = line.split()
    if len(parts) < 3:
        return None
    iface, destination, gateway_hex = parts[0], parts[1], parts[2]
    if destination != "00000000" or gateway_hex == "00000000":
        return None
    try:
        gateway = socket.inet_ntop(socket.AF_INET, bytes.fromhex(gateway_hex)[::-1])
    except (ValueError, OSError):
        return None
    return iface, gateway


def find_default_route(lines: list[str]) -> tuple[str, str]:
    """Retorna a primeira rota padrão com gateway válido."""
    for line in lines:
        found = parse_default_route(line)
        if found is not None:
            return found
    raise NetworkError("nenhuma rota padrão com gateway encontrada em /proc/net/route")


def get_gateway_and_interface(route_path: str = "/proc/net/route") -> tuple[str, str]:
    """Lê a rota padrão do kernel."""
    lines = Path(route_path).read_text(encoding="utf-8").splitlines()[1:]
    return find_default_route(lines)


def parse_arp_table(text: str) -> list[dict[str, str]]:
    """Faz o parsing do conteúdo de ``/proc/net/arp``.

    Cada linha (após o cabeçalho) tem o formato:
    ``IP address  HW type  Flags  HW address  Mask  Device``.
    """
    rows: list[dict[str, str]] = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        rows.append({
            "ip": parts[0],
            "flags": parts[2],
            "mac": parts[3],
            "iface": parts[5],
        })
    return rows


def read_arp_table(path: str = "/proc/net/arp") -> list[dict[str, str]]:
    """Lê a tabela ARP (cache de vizinhos IPv4) do kernel."""
    return parse_arp_table(Path(path).read_text(encoding="utf-8"))


def same_subnet(ip1: str, ip2: str, prefix: int = 16) -> bool:
    """Verifica se dois IPs pertencem à mesma rede /prefix."""
    net1 = ipaddress.ip_network(f"{ip1}/{prefix}", strict=False)
    net2 = ipaddress.ip_network(f"{ip2}/{prefix}", strict=False)
    return net1 == net2


def get_mac(iface: str) -> str:
    """Lê o MAC da interface via ioctl SIOCGIFHWADDR."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        data = fcntl.ioctl(sock.fileno(), SIOCGIFHWADDR, struct.pack("256s", iface.encode()[:15]))
    return arp.bytes_to_mac(data[18:24])


def get_local_ip(iface: str) -> str:
    """Lê o IPv4 da interface via ioctl SIOCGIFADDR."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        data = fcntl.ioctl(sock.fileno(), SIOCGIFADDR, struct.pack("256s", iface.encode()[:15]))
    return socket.inet_ntop(socket.AF_INET, data[20:24])


def resolve_mac(
    sock: socket.socket,
    ip: str,
    sender_mac: str,
    sender_ip: str,
    attempts: int = 3,
    timeout: float = 1.0,
) -> str:
    """Envia ARP requests até receber a reply do IP desejado."""
    sock.settimeout(timeout)
    request = arp.ethernet_header(arp.BROADCAST_MAC, sender_mac, arp.ETH_P_ARP) + arp.build_arp_request(
        sender_mac, sender_ip, ip
    )

    for _ in range(attempts):
        sock.send(request)
        while True:
            try:
                frame, _ = sock.recvfrom(65535)
            except socket.timeout:
                break
            try:
                parsed = arp.parse_arp(frame)
            except ValueError:
                continue
            if parsed["opcode"] == 2 and parsed["sender_ip"] == ip:
                return str(parsed["sender_mac"])

    raise NetworkError(f"não foi possível resolver o MAC de {ip} com {attempts} tentativas")
