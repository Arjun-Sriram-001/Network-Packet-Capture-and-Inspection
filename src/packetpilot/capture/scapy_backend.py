from __future__ import annotations
from typing import Callable, Optional
from scapy.all import sniff, rdpcap, get_if_list

from packetpilot.capture.base import CaptureBackend


class ScapyBackend(CaptureBackend):
    @classmethod
    def list_interfaces(cls) -> list[str]:
        return get_if_list()

    def start_capture(
        self,
        iface: Optional[str],
        count: int,
        callback: Callable,
        bpf: Optional[str] = None,
    ) -> None:
        def _process_packet(packet):
            callback(packet)

        sniff(
            iface=iface,
            prn=_process_packet,
            store=False,
            count=count if count > 0 else 0,
            filter=bpf,
        )

    def read_pcap(
        self,
        path: str,
        callback: Callable,
        count: int = 0,
    ) -> None:
        packets = rdpcap(path)
        for i, pkt in enumerate(packets, start=1):
            callback(pkt)
            if count and i >= count:
                break