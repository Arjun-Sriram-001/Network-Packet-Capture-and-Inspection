from __future__ import annotations
import struct
from packetpilot.plugins.base import ProtocolPlugin
from packetpilot.models import PacketInfo, DHCPInfo, AppData


class DHCPPlugin(ProtocolPlugin):
    name = "dhcp"
    layer4_protocol = "UDP"
    default_ports = [67, 68]

    DHCP_TYPES = {
        1: "DISCOVER",
        2: "OFFER",
        3: "REQUEST",
        4: "DECLINE",
        5: "ACK",
        6: "NAK",
        7: "RELEASE",
        8: "INFORM",
    }

    OPTION_MSG_TYPE = 53
    OPTION_SERVER_ID = 54
    OPTION_LEASE_TIME = 51
    OPTION_END = 255

    def can_parse(self, packet: PacketInfo, raw_bytes: bytes) -> bool:
        if packet.protocol != "UDP":
            return False
        if packet.src_port not in self.default_ports and packet.dst_port not in self.default_ports:
            return False
        if len(raw_bytes) < 240:
            return False
        if raw_bytes[0] not in (1, 2):
            return False
        if raw_bytes[4:8] != b"\x63\x82\x53\x63":
            return False
        return True

    def parse(self, packet: PacketInfo, raw_bytes: bytes) -> DHCPInfo:
        info = DHCPInfo()

        if len(raw_bytes) < 240:
            return info

        info.msg_type = self.DHCP_TYPES.get(raw_bytes[0], f"TYPE_{raw_bytes[0]}")
        info.client_mac = ":".join(f"{b:02x}" for b in raw_bytes[28:34])

        options_start = 240
        self._parse_options(raw_bytes[options_start:], info)

        return info

    def _parse_options(self, data: bytes, info: DHCPInfo) -> None:
        i = 0
        while i < len(data):
            opt = data[i]
            if opt == self.OPTION_END:
                break
            if opt == 0:
                i += 1
                continue
            if i + 1 >= len(data):
                break
            length = data[i + 1]
            if i + 2 + length > len(data):
                break
            value = data[i + 2:i + 2 + length]

            if opt == self.OPTION_MSG_TYPE and length >= 1:
                info.msg_type = self.DHCP_TYPES.get(value[0], f"TYPE_{value[0]}")
            elif opt == self.OPTION_SERVER_ID and length >= 4:
                info.server_id = ".".join(str(b) for b in value[:4])
            elif opt == self.OPTION_LEASE_TIME and length >= 4:
                info.lease_time = struct.unpack(">I", value[:4])[0]

            i += 2 + length

        if packet.dst_ip and not info.offered_ip:
            pass