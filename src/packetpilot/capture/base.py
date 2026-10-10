from __future__ import annotations
from abc import ABC, abstractmethod
from typing import Callable, Optional


class CaptureBackend(ABC):
    @abstractmethod
    def start_capture(
        self,
        iface: Optional[str],
        count: int,
        callback: Callable,
        bpf: Optional[str] = None,
    ) -> None:
        pass

    @abstractmethod
    def read_pcap(
        self,
        path: str,
        callback: Callable,
        count: int = 0,
    ) -> None:
        pass

    @classmethod
    @abstractmethod
    def list_interfaces(cls) -> list[str]:
        pass