from __future__ import annotations
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from packetpilot.models import PacketInfo


class OutputWriter(ABC):
    @abstractmethod
    def write(self, info: PacketInfo, raw_bytes: bytes) -> None:
        pass

    @abstractmethod
    def close(self) -> None:
        pass