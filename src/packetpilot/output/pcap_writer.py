from __future__ import annotations
from typing import TYPE_CHECKING, BinaryIO

if TYPE_CHECKING:
    from packetpilot.models import PacketInfo

from packetpilot.output.base import OutputWriter


class PCAPWriter(OutputWriter):
    def __init__(self, file: BinaryIO | None = None, filename: str | None = None):
        self.file = file
        self.filename = filename
        self._pcap_file = None
        self._written = 0

        if filename:
            from scapy.utils import PcapWriter
            self._pcap_file = PcapWriter(filename, append=False, sync=True)

    def write(self, info: PacketInfo, raw_bytes: bytes) -> None:
        if self._pcap_file:
            from scapy.packet import Raw
            from scapy.all import Ether, IP, IPv6, TCP, UDP, Raw as ScapyRaw
            from scapy.utils import wrpcap
            
            self._pcap_file.write(raw_bytes)
            self._written += 1

    def close(self) -> None:
        if self._pcap_file:
            self._pcap_file.close()
            self._pcap_file = None