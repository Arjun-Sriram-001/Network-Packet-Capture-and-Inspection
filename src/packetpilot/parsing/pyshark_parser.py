from __future__ import annotations
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from packetpilot.models import PacketInfo

from packetpilot.parsing.base import PacketParser


class PysharkParser(PacketParser):
    def parse(self, packet: Any, use_plugins: bool = True) -> PacketInfo:
        from packetpilot.models import PacketInfo

        info = PacketInfo(
            timestamp=float(packet.sniff_timestamp),
            src_ip=getattr(packet, "ip", None) and packet.ip.src,
            dst_ip=getattr(packet, "ip", None) and packet.ip.dst,
            protocol="OTHER",
            src_port=None,
            dst_port=None,
            size=int(packet.length),
        )

        if hasattr(packet, "ipv6"):
            info.src_ip = packet.ipv6.src
            info.dst_ip = packet.ipv6.dst

        if hasattr(packet, "tcp"):
            info.protocol = "TCP"
            info.src_port = int(packet.tcp.srcport)
            info.dst_port = int(packet.tcp.dstport)
            info.tcp_flags = packet.tcp.flags_str if hasattr(packet.tcp, "flags_str") else None
        elif hasattr(packet, "udp"):
            info.protocol = "UDP"
            info.src_port = int(packet.udp.srcport)
            info.dst_port = int(packet.udp.dstport)
        elif hasattr(packet, "icmp"):
            info.protocol = "ICMP"
        elif hasattr(packet, "arp"):
            info.protocol = "ARP"
            info.src_ip = getattr(packet.arp, "src_proto_ipv4", None)
            info.dst_ip = getattr(packet.arp, "dst_proto_ipv4", None)

        if hasattr(packet, "dns"):
            info.protocol = "DNS"
            if hasattr(packet.dns, "qry_name"):
                info.dns_query = packet.dns.qry_name
            if hasattr(packet.dns, "qry_type"):
                info.dns_qtype = str(packet.dns.qry_type)

        return info

    def get_raw_bytes(self, packet: Any) -> bytes:
        if hasattr(packet, "get_raw_packet"):
            return packet.get_raw_packet()
        return b""