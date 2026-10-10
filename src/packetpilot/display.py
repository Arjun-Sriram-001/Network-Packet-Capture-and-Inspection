from __future__ import annotations
from collections import Counter
from datetime import datetime
from rich.console import Console
from rich.table import Table

from .models import PacketInfo

PROTO_COLORS = {
    "TCP": "cyan",
    "UDP": "green",
    "DNS": "magenta",
    "ICMP": "yellow",
    "ARP": "blue",
    "OTHER": "white",
    "HTTP": "bright_magenta",
    "TLS": "bright_cyan",
    "DHCP": "bright_yellow",
    "FTP": "bright_green",
}


class PacketDisplay:
    def __init__(self, console: Console | None = None):
        self.console = console or Console()
        self.counts: Counter = Counter()
        self.total_bytes = 0
        self._print_header()

    def _print_header(self):
        self.console.print(
            "[bold]TIME      SRC IP            DST IP            PROTO  SPORT  DPORT  SIZE  INFO[/bold]"
        )

    def add(self, info: PacketInfo) -> None:
        self.counts[info.protocol] += 1
        self.total_bytes += info.size
        color = PROTO_COLORS.get(info.protocol, "white")
        t = datetime.fromtimestamp(info.timestamp).strftime("%H:%M:%S")

        extra = info.tcp_flags or ""
        if info.dns_query:
            extra = f"{info.dns_qtype} {info.dns_query}"
        if info.app_protocol and info.app_data:
            if hasattr(info.app_data, "summary"):
                extra = info.app_data.summary()
            else:
                extra = f"[{info.app_protocol}] {info.app_data}"

        self.console.print(
            f"{t}  {info.src_ip or '-':<16}  {info.dst_ip or '-':<16}  "
            f"[{color}]{info.protocol:<5}[/{color}]  "
            f"{info.src_port or '-':<5}  {info.dst_port or '-':<5}  "
            f"{info.size:<4}  {extra}"
        )

    def summary(self) -> None:
        table = Table(title="Capture Summary")
        table.add_column("Protocol")
        table.add_column("Packets", justify="right")
        for proto, n in self.counts.most_common():
            table.add_row(proto, str(n))
        table.add_section()
        table.add_row("Total", str(sum(self.counts.values())))
        table.add_row("Bytes", str(self.total_bytes))
        self.console.print(table)