from __future__ import annotations
from typing import Callable, Optional
from packetpilot.capture import get_backend
from packetpilot.parser import parse_packet


def list_interfaces() -> list[str]:
    return get_backend("scapy").list_interfaces()


def process_packet(packet):
    parsed_info = parse_packet(packet)
    print(f"[{parsed_info.timestamp}] Protocol: {parsed_info.protocol} | {parsed_info.src_ip} -> {parsed_info.dst_ip}")


def capture_live(iface: Optional[str], count: int, callback: Callable,
                 bpf: Optional[str] = None) -> None:
    backend = get_backend("scapy")
    backend.start_capture(iface, count, callback, bpf)


def capture_pcap(path: str, callback: Callable, count: int = 0) -> None:
    backend = get_backend("scapy")
    backend.read_pcap(path, callback, count)