from __future__ import annotations
from typing import TYPE_CHECKING, TextIO, BinaryIO

if TYPE_CHECKING:
    from packetpilot.output.base import OutputWriter

from packetpilot.output.rich_writer import RichWriter
from packetpilot.output.json_writer import JSONWriter
from packetpilot.output.pcap_writer import PCAPWriter
from packetpilot.output.sqlite_writer import SQLiteWriter


def get_writer(name: str, **kwargs) -> OutputWriter:
    if name == "rich":
        return RichWriter(kwargs.get("console"))
    elif name == "json":
        return JSONWriter(
            file=kwargs.get("file"),
            fields=kwargs.get("fields"),
        )
    elif name == "pcap":
        return PCAPWriter(
            file=kwargs.get("file"),
            filename=kwargs.get("filename"),
        )
    elif name == "sqlite":
        return SQLiteWriter(
            filename=kwargs.get("filename"),
        )
    else:
        raise ValueError(f"Writer '{name}' not available. Available: rich, json, pcap, sqlite")


__all__ = ["OutputWriter", "RichWriter", "JSONWriter", "PCAPWriter", "SQLiteWriter", "get_writer"]