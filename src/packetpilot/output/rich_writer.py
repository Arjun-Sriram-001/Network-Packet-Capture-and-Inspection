from __future__ import annotations
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from packetpilot.models import PacketInfo

from packetpilot.display import PacketDisplay
from packetpilot.output.base import OutputWriter


class RichWriter(OutputWriter):
    def __init__(self, console=None):
        self.display = PacketDisplay(console)

    def write(self, info: PacketInfo, raw_bytes: bytes) -> None:
        self.display.add(info)

    def close(self) -> None:
        self.display.summary()

    def summary(self) -> None:
        self.display.summary()