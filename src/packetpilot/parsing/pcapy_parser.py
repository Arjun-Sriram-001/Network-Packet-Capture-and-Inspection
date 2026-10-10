from __future__ import annotations
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from packetpilot.models import PacketInfo

from packetpilot.parsing.base import PacketParser


class PcapyParser(PacketParser):
    def parse(self, packet: bytes, use_plugins: bool = True) -> PacketInfo:
        from packetpilot.models import PacketInfo

        info = PacketInfo(
            timestamp=0.0,
            src_ip=None,
            dst_ip=None,
            protocol="OTHER",
            src_port=None,
            dst_port=None,
            size=len(packet),
        )
        return info

    def get_raw_bytes(self, packet: bytes) -> bytes:
        return packet