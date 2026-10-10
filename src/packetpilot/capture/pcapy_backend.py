from __future__ import annotations
from typing import Callable, Optional, Any

try:
    import pcapy
    PCAPY_AVAILABLE = True
except ImportError:
    pcapy = None
    PCAPY_AVAILABLE = False

from packetpilot.capture.base import CaptureBackend


class PcapyBackend(CaptureBackend):
    def __init__(self):
        if not PCAPY_AVAILABLE:
            raise RuntimeError("pcapy-ng not installed. Install with: pip install pcapy-ng")

    @classmethod
    def list_interfaces(cls) -> list[str]:
        if not PCAPY_AVAILABLE:
            return []
        try:
            return pcapy.findalldevs()
        except Exception:
            return []

    def start_capture(
        self,
        iface: Optional[str],
        count: int,
        callback: Callable,
        bpf: Optional[str] = None,
    ) -> None:
        if iface is None:
            iface = pcapy.findalldevs()[0]

        cap = pcapy.open_live(iface, 65536, True, 1000)
        if bpf:
            cap.setfilter(bpf)

        captured = 0
        while count == 0 or captured < count:
            header, payload = cap.next()
            callback(payload, header.getts())
            captured += 1

    def read_pcap(
        self,
        path: str,
        callback: Callable,
        count: int = 0,
    ) -> None:
        cap = pcapy.open_offline(path)
        captured = 0
        while count == 0 or captured < count:
            header, payload = cap.next()
            if header is None:
                break
            callback(payload, header.getts())
            captured += 1