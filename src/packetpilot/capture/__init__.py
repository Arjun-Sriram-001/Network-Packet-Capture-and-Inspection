from __future__ import annotations
from typing import Callable, Optional
from scapy.all import Packet

from packetpilot.capture.base import CaptureBackend
from packetpilot.capture.scapy_backend import ScapyBackend
from packetpilot.parser import parse_packet

try:
    from packetpilot.capture.pyshark_backend import PysharkBackend
except ImportError:
    PysharkBackend = None

try:
    from packetpilot.capture.pcapy_backend import PcapyBackend
except ImportError:
    PcapyBackend = None


def get_backend(name: str) -> CaptureBackend:
    backends = {
        "scapy": ScapyBackend,
        "pyshark": PysharkBackend,
        "pcapy": PcapyBackend,
    }
    if name not in backends or backends[name] is None:
        available = [k for k, v in backends.items() if v is not None]
        raise ValueError(f"Backend '{name}' not available. Available: {available}")
    return backends[name]()


def list_backends() -> list[str]:
    backends = {
        "scapy": ScapyBackend,
        "pyshark": PysharkBackend,
        "pcapy": PcapyBackend,
    }
    return [k for k, v in backends.items() if v is not None]


def list_interfaces() -> list[str]:
    return get_backend("scapy").list_interfaces()


def capture_live(iface: Optional[str], count: int, callback: Callable,
                 bpf: Optional[str] = None) -> None:
    backend = get_backend("scapy")
    backend.start_capture(iface, count, callback, bpf)


def capture_pcap(path: str, callback: Callable, count: int = 0) -> None:
    backend = get_backend("scapy")
    backend.read_pcap(path, callback, count)


def process_packet(packet: Packet) -> None:
    parsed_info = parse_packet(packet)
    print(f"[{parsed_info.timestamp}] Protocol: {parsed_info.protocol} | {parsed_info.src_ip} -> {parsed_info.dst_ip}")


__all__ = [
    "CaptureBackend", "ScapyBackend", "get_backend", "list_backends",
    "list_interfaces", "capture_live", "capture_pcap", "process_packet",
]