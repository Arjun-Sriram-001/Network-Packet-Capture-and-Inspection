from __future__ import annotations
from typing import Callable, Optional
from scapy.all import sniff, rdpcap, get_if_list


def list_interfaces() -> list[str]:
    return get_if_list()


def capture_live(iface: Optional[str], count: int, callback: Callable,
                 bpf: Optional[str] = None) -> None:
    sniff(iface=iface, prn=callback, store=False, count=count, filter=bpf)


def capture_pcap(path: str, callback: Callable, count: int = 0) -> None:
    for i, pkt in enumerate(rdpcap(path), start=1):
        callback(pkt)
        if count and i >= count:
            break