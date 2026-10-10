from __future__ import annotations
from typing import Callable, Optional, Any

try:
    import pyshark
    PYSHARK_AVAILABLE = True
except ImportError:
    pyshark = None
    PYSHARK_AVAILABLE = False

from packetpilot.capture.base import CaptureBackend


class PysharkBackend(CaptureBackend):
    def __init__(self):
        if not PYSHARK_AVAILABLE:
            raise RuntimeError("pyshark not installed. Install with: pip install pyshark")

    @classmethod
    def list_interfaces(cls) -> list[str]:
        if not PYSHARK_AVAILABLE:
            return []
        try:
            import pyshark
            capture = pyshark.LiveCapture()
            return capture.interfaces
        except Exception:
            return []

    def start_capture(
        self,
        iface: Optional[str],
        count: int,
        callback: Callable,
        bpf: Optional[str] = None,
    ) -> None:
        capture = pyshark.LiveCapture(
            interface=iface,
            bpf_filter=bpf,
            use_json=True,
            include_raw=True,
        )
        for i, pkt in enumerate(capture.sniff_continuously(packet_count=count if count > 0 else None)):
            callback(pkt)

    def read_pcap(
        self,
        path: str,
        callback: Callable,
        count: int = 0,
    ) -> None:
        capture = pyshark.FileCapture(path, use_json=True, include_raw=True)
        for i, pkt in enumerate(capture, start=1):
            callback(pkt)
            if count and i >= count:
                break
        capture.close()