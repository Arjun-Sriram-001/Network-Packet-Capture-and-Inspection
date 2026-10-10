from __future__ import annotations
import json
import sys
from typing import TYPE_CHECKING, TextIO

if TYPE_CHECKING:
    from packetpilot.models import PacketInfo

from packetpilot.output.base import OutputWriter


class JSONWriter(OutputWriter):
    def __init__(self, file: TextIO | None = None, fields: list[str] | None = None):
        self.file = file or sys.stdout
        self.fields = fields

    def write(self, info: PacketInfo, raw_bytes: bytes) -> None:
        data = info.to_dict()
        if self.fields:
            data = {k: v for k, v in data.items() if k in self.fields}
        self.file.write(json.dumps(data) + "\n")
        self.file.flush()

    def close(self) -> None:
        if self.file is not sys.stdout:
            self.file.close()