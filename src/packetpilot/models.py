from __future__ import annotations
from dataclasses import dataclass, asdict, field
from typing import Optional, Union, Any


@dataclass
class HTTPInfo:
    method: Optional[str] = None
    url: Optional[str] = None
    host: Optional[str] = None
    user_agent: Optional[str] = None
    status_code: Optional[int] = None
    content_type: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}

    def summary(self) -> str:
        if self.method and self.url:
            return f"{self.method} {self.url}"
        if self.status_code:
            return f"HTTP/{self.status_code}"
        return "HTTP"


@dataclass
class TLSInfo:
    sni: Optional[str] = None
    version: Optional[str] = None
    cipher_suite: Optional[str] = None
    cert_subject: Optional[str] = None
    cert_issuer: Optional[str] = None
    cert_not_after: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}

    def summary(self) -> str:
        if self.sni:
            return f"SNI: {self.sni}"
        if self.version:
            return f"TLS {self.version}"
        return "TLS"


@dataclass
class DHCPInfo:
    msg_type: Optional[str] = None
    offered_ip: Optional[str] = None
    server_id: Optional[str] = None
    lease_time: Optional[int] = None
    client_mac: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}

    def summary(self) -> str:
        if self.msg_type and self.offered_ip:
            return f"DHCP {self.msg_type} {self.offered_ip}"
        if self.msg_type:
            return f"DHCP {self.msg_type}"
        return "DHCP"


@dataclass
class FTPInfo:
    command: Optional[str] = None
    argument: Optional[str] = None
    response_code: Optional[int] = None
    response_text: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}

    def summary(self) -> str:
        if self.command:
            return f"FTP {self.command} {self.argument or ''}".strip()
        if self.response_code:
            return f"FTP {self.response_code} {self.response_text or ''}".strip()
        return "FTP"


AppData = Union[HTTPInfo, TLSInfo, DHCPInfo, FTPInfo, dict]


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
    app_protocol: Optional[str] = None
    app_data: Optional[AppData] = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if self.app_data and hasattr(self.app_data, "to_dict"):
            d["app_data"] = self.app_data.to_dict()
        elif self.app_data:
            d["app_data"] = self.app_data
        return d


@dataclass
class FilterSpec:
    protocol: Optional[str] = None
    ip: Optional[str] = None
    port: Optional[int] = None