from __future__ import annotations
import re
from packetpilot.plugins.base import ProtocolPlugin
from packetpilot.models import PacketInfo, FTPInfo, AppData


class FTPPlugin(ProtocolPlugin):
    name = "ftp"
    layer4_protocol = "TCP"
    default_ports = [21, 2121, 990]

    _COMMAND_RE = re.compile(rb"^(USER|PASS|ACCT|CWD|CDUP|SMNT|QUIT|REIN|PORT|PASV|TYPE|STRU|MODE|RETR|STOR|STOU|APPE|ALLO|REST|RNFR|RNTO|ABOR|DELE|RMD|MKD|PWD|LIST|NLST|SITE|SYST|STAT|HELP|NOOP)\s*(.*)\r?\n", re.IGNORECASE)
    _RESPONSE_RE = re.compile(rb"^(\d{3})[\s-](.*?)\r?\n", re.MULTILINE)

    def can_parse(self, packet: PacketInfo, raw_bytes: bytes) -> bool:
        if packet.protocol != "TCP":
            return False
        if packet.src_port not in self.default_ports and packet.dst_port not in self.default_ports:
            return False
        payload = raw_bytes.lstrip()
        if payload.startswith(b"220 ") or payload.startswith(b"421 "):
            return True
        cmd_match = self._COMMAND_RE.match(payload)
        return bool(cmd_match)

    def parse(self, packet: PacketInfo, raw_bytes: bytes) -> FTPInfo:
        info = FTPInfo()
        payload = raw_bytes.lstrip()

        cmd_match = self._COMMAND_RE.match(payload)
        if cmd_match:
            info.command = cmd_match.group(1).decode("ascii", errors="ignore").upper()
            arg = cmd_match.group(2).decode("ascii", errors="ignore").strip()
            if arg:
                info.argument = arg
            return info

        resp_match = self._RESPONSE_RE.match(payload)
        if resp_match:
            info.response_code = int(resp_match.group(1).decode("ascii", errors="ignore"))
            info.response_text = resp_match.group(2).decode("ascii", errors="ignore").strip()
            return info

        return info