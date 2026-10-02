from __future__ import annotations
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.layers.dns import DNS, DNSQR

from .models import PacketInfo

DNS_QTYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
    16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY",
}

TCP_FLAG_MAP = [
    ("F", "FIN"), ("S", "SYN"), ("R", "RST"), ("P", "PSH"),
    ("A", "ACK"), ("U", "URG"), ("E", "ECE"), ("C", "CWR"),
]


def _tcp_flags(flag_str: str) -> str:
    names = [name for letter, name in TCP_FLAG_MAP if letter in flag_str]
    return ",".join(names)


def parse_packet(pkt) -> PacketInfo:
    info = PacketInfo(
        timestamp=float(getattr(pkt, "time", 0.0)),
        src_ip=None, dst_ip=None, protocol="OTHER",
        src_port=None, dst_port=None, size=len(pkt),
    )

    if pkt.haslayer(IP):
        info.src_ip, info.dst_ip = pkt[IP].src, pkt[IP].dst
    elif pkt.haslayer(IPv6):
        info.src_ip, info.dst_ip = pkt[IPv6].src, pkt[IPv6].dst
    elif pkt.haslayer(ARP):
        info.protocol = "ARP"
        info.src_ip, info.dst_ip = pkt[ARP].psrc, pkt[ARP].pdst
        return info

    if pkt.haslayer(TCP):
        info.protocol = "TCP"
        info.src_port, info.dst_port = int(pkt[TCP].sport), int(pkt[TCP].dport)
        info.tcp_flags = _tcp_flags(str(pkt[TCP].flags))
    elif pkt.haslayer(UDP):
        info.protocol = "UDP"
        info.src_port, info.dst_port = int(pkt[UDP].sport), int(pkt[UDP].dport)
    elif pkt.haslayer(ICMP):
        info.protocol = "ICMP"

    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
        info.protocol = "DNS"
        qr = pkt[DNSQR]
        qname = qr.qname
        info.dns_query = (qname.decode(errors="replace") if isinstance(qname, bytes) else str(qname)).rstrip(".")
        info.dns_qtype = DNS_QTYPES.get(int(qr.qtype), str(qr.qtype))

    return info