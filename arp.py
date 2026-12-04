"""Construção e parsing de frames Ethernet/ARP usando apenas ``struct``.

Este módulo não abre sockets: ele apenas transforma endereços em bytes e
bytes em endereços. Isso mantém a parte mais didática do trabalho fácil de
testar sem privilégios de rede.
"""

from __future__ import annotations

import re
import socket
import struct

ETH_P_ARP = 0x0806
ETH_P_IP = 0x0800
ETH_P_ALL = 0x0003

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
ZERO_MAC = "00:00:00:00:00:00"

_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")


def mac_to_bytes(mac: str) -> bytes:
    """Converte ``aa:bb:cc:dd:ee:ff`` em 6 bytes."""
    if not _MAC_RE.fullmatch(mac):
        raise ValueError(f"MAC inválido: {mac!r}")
    return bytes.fromhex(mac.replace(":", ""))


def bytes_to_mac(raw: bytes) -> str:
    """Converte 6 bytes em ``aa:bb:cc:dd:ee:ff``."""
    if len(raw) != 6:
        raise ValueError(f"MAC deve ter 6 bytes, recebi {len(raw)}")
    return ":".join(f"{byte:02x}" for byte in raw)


def ip_to_bytes(ip: str) -> bytes:
    """Converte um IPv4 em 4 bytes (valida o formato)."""
    try:
        return socket.inet_pton(socket.AF_INET, ip)
    except OSError as exc:
        raise ValueError(f"IPv4 inválido: {ip!r}") from exc


def bytes_to_ip(raw: bytes) -> str:
    """Converte 4 bytes em IPv4."""
    if len(raw) != 4:
        raise ValueError(f"IPv4 deve ter 4 bytes, recebi {len(raw)}")
    return socket.inet_ntop(socket.AF_INET, raw)


def ethernet_header(dst_mac: str, src_mac: str, ethertype: int) -> bytes:
    """Monta o cabeçalho Ethernet: dst(6) | src(6) | type(2)."""
    return struct.pack("!6s6sH", mac_to_bytes(dst_mac), mac_to_bytes(src_mac), ethertype)


def arp_packet(
    opcode: int,
    sender_mac: str,
    sender_ip: str,
    target_mac: str,
    target_ip: str,
) -> bytes:
    """Monta o payload ARP (28 bytes).

    Formato: htype(2) | ptype(2) | hlen(1) | plen(1) | opcode(2)
             | sha(6) | spa(4) | tha(6) | tpa(4)
    """
    if opcode not in (1, 2):
        raise ValueError(f"opcode ARP deve ser 1 ou 2, recebi {opcode}")
    return struct.pack(
        "!HHBBH6s4s6s4s",
        1,          # htype: Ethernet
        0x0800,     # ptype: IPv4
        6,          # hlen: tamanho do MAC
        4,          # plen: tamanho do IPv4
        opcode,
        mac_to_bytes(sender_mac),
        ip_to_bytes(sender_ip),
        mac_to_bytes(target_mac),
        ip_to_bytes(target_ip),
    )


def build_arp_frame(
    dst_mac: str,
    src_mac: str,
    opcode: int,
    sender_mac: str,
    sender_ip: str,
    target_mac: str,
    target_ip: str,
) -> bytes:
    """Frame Ethernet completo contendo um pacote ARP."""
    return (
        ethernet_header(dst_mac, src_mac, ETH_P_ARP)
        + arp_packet(opcode, sender_mac, sender_ip, target_mac, target_ip)
    )


def build_arp_request(sender_mac: str, sender_ip: str, target_ip: str) -> bytes:
    """ARP request broadcasts: 'quem tem target_ip? me responde em sender_mac'."""
    return arp_packet(1, sender_mac, sender_ip, ZERO_MAC, target_ip)


def parse_ethertype(frame: bytes) -> int:
    """Lê o EtherType do offset 14."""
    if len(frame) < 14:
        raise ValueError("frame Ethernet muito curto")
    return struct.unpack_from("!H", frame, 12)[0]


def parse_arp(frame: bytes) -> dict[str, object]:
    """Faz o parsing de um frame Ethernet que contém ARP."""
    if len(frame) < 14 + 28:
        raise ValueError("frame ARP muito curto")
    if parse_ethertype(frame) != ETH_P_ARP:
        raise ValueError("frame não é ARP")

    htype, ptype, hlen, plen, opcode, sha, spa, tha, tpa = struct.unpack_from(
        "!HHBBH6s4s6s4s", frame, 14
    )
    if (htype, ptype, hlen, plen) != (1, 0x0800, 6, 4):
        raise ValueError("formato ARP não suportado")

    return {
        "htype": htype,
        "ptype": ptype,
        "hlen": hlen,
        "plen": plen,
        "opcode": opcode,
        "sender_mac": bytes_to_mac(sha),
        "sender_ip": bytes_to_ip(spa),
        "target_mac": bytes_to_mac(tha),
        "target_ip": bytes_to_ip(tpa),
    }


def parse_ipv4(frame: bytes) -> dict[str, object]:
    """Lê os campos básicos de um frame Ethernet com IPv4."""
    if len(frame) < 14 + 20:
        raise ValueError("frame IPv4 muito curto")
    if parse_ethertype(frame) != ETH_P_IP:
        raise ValueError("frame não é IPv4")
    if frame[14] >> 4 != 4:
        raise ValueError("não é IPv4")

    ihl = (frame[14] & 0x0F) * 4
    if ihl < 20 or len(frame) < 14 + ihl:
        raise ValueError("cabeçalho IPv4 inválido")

    protocol = frame[14 + 9]
    src_ip = bytes_to_ip(frame[14 + 12 : 14 + 16])
    dst_ip = bytes_to_ip(frame[14 + 16 : 14 + 20])
    return {
        "protocol": protocol,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "payload_offset": 14 + ihl,
    }
