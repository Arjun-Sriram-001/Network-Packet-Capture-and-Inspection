from __future__ import annotations
from typing import Optional
from scapy.all import Packet, IP, IPv6, TCP, UDP, ICMP, DNS, ARP, Raw
from packetpilot.models import PacketInfo
from packetpilot.plugins import registry


TCP_FLAG_MAP = [
    ("S", "SYN"),
    ("A", "ACK"),
    ("F", "FIN"),
    ("U", "URG"),
    ("R", "RST"),
    ("E", "ECE"),
    ("P", "PSH"),
    ("C", "CWR"),
]


def _top_flags(flag_str: str) -> str:
    names = []
    for letter, name in TCP_FLAG_MAP:
        if letter in flag_str:
            names.append(name)
    return ", ".join(names)


def _get_raw_bytes(pkt: Packet) -> bytes:
    if pkt.haslayer(Raw):
        return bytes(pkt[Raw].load)
    return bytes(pkt)


def parse_packet(pkt: Packet, use_plugins: bool = True) -> PacketInfo:
    timestamp = float(getattr(pkt, "time", 0.0))
    size = len(pkt)

    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    protocol: str = "OTHER"
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: Optional[str] = None
    dns_query: Optional[str] = None
    dns_qtype: Optional[str] = None

    if pkt.haslayer(IP):
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
    elif pkt.haslayer(IPv6):
        src_ip = pkt[IPv6].src
        dst_ip = pkt[IPv6].dst

    if pkt.haslayer(TCP):
        protocol = "TCP"
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
        if pkt[TCP].flags:
            tcp_flags = _top_flags(str(pkt[TCP].flags))
    elif pkt.haslayer(UDP):
        protocol = "UDP"
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport
    elif pkt.haslayer(ICMP):
        protocol = "ICMP"
    elif pkt.haslayer(ARP):
        protocol = "ARP"
        if hasattr(pkt[ARP], "psrc"):
            src_ip = pkt[ARP].psrc
        if hasattr(pkt[ARP], "pdst"):
            dst_ip = pkt[ARP].pdst

    if pkt.haslayer(DNS):
        protocol = "DNS"
        dns_layer = pkt[DNS]
        if dns_layer.qd:
            try:
                dns_query = dns_layer.qd.qname.decode("utf-8", errors="ignore").rstrip(".")
                qtype_val = dns_layer.qd.qtype
                if qtype_val == 1:
                    dns_qtype = "A"
                elif qtype_val == 28:
                    dns_qtype = "AAAA"
                elif qtype_val == 15:
                    dns_qtype = "MX"
                elif qtype_val == 16:
                    dns_qtype = "TXT"
                elif qtype_val == 5:
                    dns_qtype = "CNAME"
                else:
                    dns_qtype = str(qtype_val)
            except Exception:
                pass

    info = PacketInfo(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        size=size,
        tcp_flags=tcp_flags,
        dns_query=dns_query,
        dns_qtype=dns_qtype,
    )

    if use_plugins:
        raw_bytes = _get_raw_bytes(pkt)
        matching_plugins = registry.find_matching(info, raw_bytes)
        for plugin in matching_plugins:
            try:
                app_data = plugin.parse(info, raw_bytes)
                info.app_protocol = plugin.name.upper()
                info.app_data = app_data
                break
            except Exception:
                pass

    return info