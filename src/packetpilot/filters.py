from __future__ import annotations
from .models import PacketInfo, FilterSpec


def matches(info: PacketInfo, spec: FilterSpec) -> bool:
    if spec.protocol and info.protocol != spec.protocol.upper():
        if not (spec.protocol.upper() == "UDP" and info.protocol == "DNS"):
            return False
    if spec.ip and spec.ip not in (info.src_ip, info.dst_ip):
        return False
    if spec.port is not None and spec.port not in (info.src_port, info.dst_port):
        return False
    return True