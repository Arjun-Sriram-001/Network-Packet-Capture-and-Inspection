from __future__ import annotations
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from packetpilot.parsing.base import PacketParser

from packetpilot.parsing.scapy_parser import ScapyParser

try:
    from packetpilot.parsing.pyshark_parser import PysharkParser
except ImportError:
    PysharkParser = None

try:
    from packetpilot.parsing.pcapy_parser import PcapyParser
except ImportError:
    PcapyParser = None


def get_parser(backend: str) -> PacketParser:
    parsers = {
        "scapy": ScapyParser,
        "pyshark": PysharkParser,
        "pcapy": PcapyParser,
    }
    if backend not in parsers or parsers[backend] is None:
        available = [k for k, v in parsers.items() if v is not None]
        raise ValueError(f"Parser for '{backend}' not available. Available: {available}")
    return parsers[backend]()


__all__ = ["PacketParser", "ScapyParser", "get_parser"]