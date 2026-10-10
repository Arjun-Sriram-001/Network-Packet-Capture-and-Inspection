from __future__ import annotations
import re
from packetpilot.plugins.base import ProtocolPlugin
from packetpilot.models import PacketInfo, HTTPInfo, AppData


class HTTPPlugin(ProtocolPlugin):
    name = "http"
    layer4_protocol = "TCP"
    default_ports = [80, 8080, 8000, 8888, 3000, 5000, 8443]

    _REQUEST_RE = re.compile(rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT)\s+(\S+)\s+HTTP/\d\.\d")
    _RESPONSE_RE = re.compile(rb"^HTTP/\d\.\d\s+(\d{3})")
    _HOST_RE = re.compile(rb"Host:\s*([^\r\n]+)", re.IGNORECASE)
    _UA_RE = re.compile(rb"User-Agent:\s*([^\r\n]+)", re.IGNORECASE)
    _CONTENT_TYPE_RE = re.compile(rb"Content-Type:\s*([^\r\n]+)", re.IGNORECASE)

    def can_parse(self, packet: PacketInfo, raw_bytes: bytes) -> bool:
        if packet.protocol != "TCP":
            return False
        if packet.src_port not in self.default_ports and packet.dst_port not in self.default_ports:
            return False
        payload = raw_bytes
        if b"HTTP" not in payload[:100]:
            return False
        return True

    def parse(self, packet: PacketInfo, raw_bytes: bytes) -> HTTPInfo:
        info = HTTPInfo()

        # Check for request
        req_match = self._REQUEST_RE.search(raw_bytes)
        if req_match:
            info.method = req_match.group(1).decode("utf-8", errors="ignore")
            info.url = req_match.group(2).decode("utf-8", errors="ignore")
            host_match = self._HOST_RE.search(raw_bytes)
            if host_match:
                info.host = host_match.group(1).decode("utf-8", errors="ignore").strip()
            ua_match = self._UA_RE.search(raw_bytes)
            if ua_match:
                info.user_agent = ua_match.group(1).decode("utf-8", errors="ignore").strip()
            return info

        # Check for response
        resp_match = self._RESPONSE_RE.search(raw_bytes)
        if resp_match:
            info.status_code = int(resp_match.group(1).decode("utf-8", errors="ignore"))
            ct_match = self._CONTENT_TYPE_RE.search(raw_bytes)
            if ct_match:
                info.content_type = ct_match.group(1).decode("utf-8", errors="ignore").strip()
            return info

        return info