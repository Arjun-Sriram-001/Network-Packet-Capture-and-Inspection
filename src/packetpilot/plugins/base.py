from __future__ import annotations
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from packetpilot.models import PacketInfo, AppData


class ProtocolPlugin(ABC):
    name: str
    layer4_protocol: str = "TCP"
    default_ports: list[int] = []

    @abstractmethod
    def can_parse(self, packet: PacketInfo, raw_bytes: bytes) -> bool:
        """Fast check: port match + protocol hint"""

    @abstractmethod
    def parse(self, packet: PacketInfo, raw_bytes: bytes) -> AppData:
        """Deep inspection, returns typed dataclass"""

    def get_display_summary(self, app_data: AppData) -> str:
        """One-line summary for Rich display"""
        if hasattr(app_data, "summary"):
            return app_data.summary()
        return self.name.upper()