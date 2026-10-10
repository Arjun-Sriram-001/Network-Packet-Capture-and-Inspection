from __future__ import annotations
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from packetpilot.models import PacketInfo


class PacketParser(ABC):
    @abstractmethod
    def parse(self, packet: Any, use_plugins: bool = True) -> PacketInfo:
        pass

    @abstractmethod
    def get_raw_bytes(self, packet: Any) -> bytes:
        pass