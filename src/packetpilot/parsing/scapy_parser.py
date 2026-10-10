from __future__ import annotations
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from packetpilot.models import PacketInfo

from scapy.all import Packet, Raw

from packetpilot.parser import parse_packet as scapy_parse_packet
from packetpilot.parsing.base import PacketParser


class ScapyParser(PacketParser):
    def parse(self, packet: Packet, use_plugins: bool = True) -> PacketInfo:
        return scapy_parse_packet(packet, use_plugins=use_plugins)

    def get_raw_bytes(self, packet: Packet) -> bytes:
        if packet.haslayer(Raw):
            return bytes(packet[Raw].load)
        return bytes(packet)