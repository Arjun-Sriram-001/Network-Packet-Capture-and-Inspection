from __future__ import annotations
from typing import Callable, Optional
from scapy.all import sniff, rdpcap, get_if_list
from packetpilot.parser import parse_packet


def list_interfaces() -> list[str]:
    return get_if_list()


def process_packet(packet):
    parsed_info = parse_packet(packet)
    print(f"[{parsed_info.timestamp}] Protocol: {parsed_info.protocol} | {parsed_info.src_ip} -> {parsed_info.dst_ip}")


def capture_live(iface: Optional[str], count: int, callback: Callable,
                 bpf: Optional[str] = None) -> None:
    def _process_packet(packet):
        parsed_info = parse_packet(packet)
        callback(parsed_info)
    sniff(iface=iface, prn=_process_packet, store=False, count=count, filter=bpf)


def capture_pcap(path: str, callback: Callable, count: int = 0) -> None:
    for i, pkt in enumerate(rdpcap(path), start=1):
        parsed_info = parse_packet(pkt)
        callback(parsed_info)
        if count and i >= count:
            break