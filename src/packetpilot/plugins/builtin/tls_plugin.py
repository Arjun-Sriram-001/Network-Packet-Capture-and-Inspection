from __future__ import annotations
import struct
from packetpilot.plugins.base import ProtocolPlugin
from packetpilot.models import PacketInfo, TLSInfo, AppData


class TLSPlugin(ProtocolPlugin):
    name = "tls"
    layer4_protocol = "TCP"
    default_ports = [443, 8443, 9443, 993, 995, 465, 587, 636, 853]

    TLS_HANDSHAKE = 0x16
    CLIENT_HELLO = 0x01
    SERVER_HELLO = 0x02
    CERTIFICATE = 0x0b

    TLS_VERSIONS = {
        0x0300: "SSL 3.0",
        0x0301: "TLS 1.0",
        0x0302: "TLS 1.1",
        0x0303: "TLS 1.2",
        0x0304: "TLS 1.3",
    }

    def can_parse(self, packet: PacketInfo, raw_bytes: bytes) -> bool:
        if packet.protocol != "TCP":
            return False
        if packet.src_port not in self.default_ports and packet.dst_port not in self.default_ports:
            return False
        if len(raw_bytes) < 5:
            return False
        if raw_bytes[0] != self.TLS_HANDSHAKE:
            return False
        return True

    def parse(self, packet: PacketInfo, raw_bytes: bytes) -> TLSInfo:
        info = TLSInfo()

        if len(raw_bytes) < 5:
            return info

        if raw_bytes[0] != self.TLS_HANDSHAKE:
            return info

        version = struct.unpack(">H", raw_bytes[1:3])[0]
        info.version = self.TLS_VERSIONS.get(version, f"0x{version:04x}")

        if len(raw_bytes) < 6:
            return info

        handshake_type = raw_bytes[5]

        if handshake_type == self.CLIENT_HELLO:
            self._parse_client_hello(raw_bytes[6:], info)
        elif handshake_type == self.SERVER_HELLO:
            self._parse_server_hello(raw_bytes[6:], info)
        elif handshake_type == self.CERTIFICATE:
            self._parse_certificate(raw_bytes[6:], info)

        return info

    def _parse_client_hello(self, data: bytes, info: TLSInfo) -> None:
        if len(data) < 34:
            return

        session_id_len = data[34]
        offset = 35 + session_id_len

        if offset + 2 > len(data):
            return

        cipher_suites_len = struct.unpack(">H", data[offset:offset+2])[0]
        offset += 2 + cipher_suites_len

        if offset >= len(data):
            return

        compression_methods_len = data[offset]
        offset += 1 + compression_methods_len

        if offset + 2 > len(data):
            return

        extensions_len = struct.unpack(">H", data[offset:offset+2])[0]
        offset += 2
        end = offset + extensions_len

        while offset + 4 <= end:
            ext_type = struct.unpack(">H", data[offset:offset+2])[0]
            ext_len = struct.unpack(">H", data[offset+2:offset+4])[0]
            ext_data = data[offset+4:offset+4+ext_len]

            if ext_type == 0:
                self._parse_sni(ext_data, info)

            offset += 4 + ext_len

    def _parse_sni(self, data: bytes, info: TLSInfo) -> None:
        if len(data) < 5:
            return
        list_len = struct.unpack(">H", data[0:2])[0]
        offset = 2
        while offset + 3 <= len(data):
            name_type = data[offset]
            name_len = struct.unpack(">H", data[offset+1:offset+3])[0]
            if name_type == 0 and offset + 3 + name_len <= len(data):
                info.sni = data[offset+3:offset+3+name_len].decode("utf-8", errors="ignore")
                break
            offset += 3 + name_len

    def _parse_server_hello(self, data: bytes, info: TLSInfo) -> None:
        if len(data) < 38:
            return

    def _parse_certificate(self, data: bytes, info: TLSInfo) -> None:
        pass