from __future__ import annotations
from dataclasses import dataclass, asdict
from typing import Optional
@dataclass
class PacketInfo:
    timestamp: float
    src_ip: Optional[str]
    dst_ip: Optional[str]
    protocol: str
    src_port: Optional[int]
    dst_port: Optional[int]
    size: int
    tcp_flags: Optional[str] = None
    dns_query: Optional[str] = None
    dns_qtype: Optional[str] = None
    def to_dict(self) -> dict:
        return asdict(self)
@dataclass
class FilterSpec:
    protocol: Optional[str] = None
    ip: Optional[str] = None
    port: Optional[int] = None