from __future__ import annotations
import json
import sqlite3
import time
from collections import Counter
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from packetpilot.models import PacketInfo

from packetpilot.output.base import OutputWriter


class SQLiteWriter(OutputWriter):
    """Stores captured packets and session metrics in a local SQLite database."""

    def __init__(self, filename: str | None = None, batch_size: int = 50):
        self.filename = filename or "packetpilot.db"
        self.batch_size = batch_size
        self.conn = sqlite3.connect(self.filename)
        self.conn.row_factory = sqlite3.Row
        self._batch: list[tuple[Any, ...]] = []

        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_counts: Counter[str] = Counter()
        self.start_time = time.time()

        self._init_db()
        self.session_id = self._create_session()

    def _init_db(self) -> None:
        with self.conn:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    start_time REAL NOT NULL,
                    end_time REAL,
                    total_packets INTEGER DEFAULT 0,
                    total_bytes INTEGER DEFAULT 0,
                    protocol_counts TEXT
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS packets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id INTEGER NOT NULL,
                    timestamp REAL NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    protocol TEXT NOT NULL,
                    src_port INTEGER,
                    dst_port INTEGER,
                    size INTEGER NOT NULL,
                    tcp_flags TEXT,
                    dns_query TEXT,
                    dns_qtype TEXT,
                    app_protocol TEXT,
                    app_data TEXT,
                    FOREIGN KEY (session_id) REFERENCES sessions (id)
                )
                """
            )
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_packets_session ON packets(session_id)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_packets_protocol ON packets(protocol)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_packets_src ON packets(src_ip)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_packets_dst ON packets(dst_ip)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_packets_time ON packets(timestamp)")

    def _create_session(self) -> int:
        with self.conn:
            cursor = self.conn.execute(
                "INSERT INTO sessions (start_time, total_packets, total_bytes, protocol_counts) VALUES (?, 0, 0, ?)",
                (self.start_time, "{}"),
            )
            return cursor.lastrowid or 1

    def write(self, info: PacketInfo, raw_bytes: bytes) -> None:
        self.total_packets += 1
        self.total_bytes += info.size
        self.protocol_counts[info.protocol] += 1

        app_data_str = None
        if info.app_data:
            if hasattr(info.app_data, "to_dict"):
                app_data_str = json.dumps(info.app_data.to_dict())
            elif isinstance(info.app_data, dict):
                app_data_str = json.dumps(info.app_data)
            else:
                app_data_str = json.dumps(str(info.app_data))

        row = (
            self.session_id,
            float(info.timestamp) if info.timestamp is not None else 0.0,
            str(info.src_ip) if info.src_ip is not None else None,
            str(info.dst_ip) if info.dst_ip is not None else None,
            str(info.protocol) if info.protocol is not None else "OTHER",
            int(info.src_port) if info.src_port is not None else None,
            int(info.dst_port) if info.dst_port is not None else None,
            int(info.size) if info.size is not None else 0,
            str(info.tcp_flags) if info.tcp_flags is not None else None,
            str(info.dns_query) if info.dns_query is not None else None,
            str(info.dns_qtype) if info.dns_qtype is not None else None,
            str(info.app_protocol) if info.app_protocol is not None else None,
            app_data_str,
        )
        self._batch.append(row)

        if len(self._batch) >= self.batch_size:
            self._flush_batch()

    def _flush_batch(self) -> None:
        if not self._batch:
            return
        with self.conn:
            self.conn.executemany(
                """
                INSERT INTO packets (
                    session_id, timestamp, src_ip, dst_ip, protocol,
                    src_port, dst_port, size, tcp_flags, dns_query,
                    dns_qtype, app_protocol, app_data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                self._batch,
            )
        self._batch.clear()

    def close(self) -> None:
        self._flush_batch()
        end_time = time.time()
        with self.conn:
            self.conn.execute(
                """
                UPDATE sessions
                SET end_time = ?, total_packets = ?, total_bytes = ?, protocol_counts = ?
                WHERE id = ?
                """,
                (
                    end_time,
                    self.total_packets,
                    self.total_bytes,
                    json.dumps(dict(self.protocol_counts)),
                    self.session_id,
                ),
            )
        self.conn.close()


def print_db_summary(filename: str) -> None:
    """Read and display summary statistics from an SQLite database."""
    conn = sqlite3.connect(filename)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) AS count, SUM(total_packets) AS total_pkts, SUM(total_bytes) AS total_bytes FROM sessions")
        session_stat = cur.fetchone()

        total_sessions = session_stat["count"] if session_stat else 0
        total_pkts = session_stat["total_pkts"] or 0
        total_bytes = session_stat["total_bytes"] or 0

        print(f"\n================ Database Summary: {filename} ================")
        print(f"Total Sessions:   {total_sessions}")
        print(f"Total Packets:    {total_pkts}")
        print(f"Total Data:       {total_bytes} bytes ({total_bytes / 1024:.2f} KB)")

        # Protocol distribution
        cur.execute("SELECT protocol, COUNT(*) AS count FROM packets GROUP BY protocol ORDER BY count DESC")
        proto_rows = cur.fetchall()
        if proto_rows:
            print("\nProtocol Distribution:")
            for row in proto_rows:
                print(f"  {row['protocol']:<10}: {row['count']} packets")

        # Top source IPs
        cur.execute("SELECT src_ip, COUNT(*) AS count FROM packets WHERE src_ip IS NOT NULL GROUP BY src_ip ORDER BY count DESC LIMIT 5")
        src_rows = cur.fetchall()
        if src_rows:
            print("\nTop 5 Source IPs:")
            for row in src_rows:
                print(f"  {row['src_ip']:<18}: {row['count']} packets")

        # Top destination IPs
        cur.execute("SELECT dst_ip, COUNT(*) AS count FROM packets WHERE dst_ip IS NOT NULL GROUP BY dst_ip ORDER BY count DESC LIMIT 5")
        dst_rows = cur.fetchall()
        if dst_rows:
            print("\nTop 5 Destination IPs:")
            for row in dst_rows:
                print(f"  {row['dst_ip']:<18}: {row['count']} packets")

        # DNS queries
        cur.execute("SELECT dns_query, COUNT(*) AS count FROM packets WHERE dns_query IS NOT NULL GROUP BY dns_query ORDER BY count DESC LIMIT 5")
        dns_rows = cur.fetchall()
        if dns_rows:
            print("\nTop 5 DNS Queries:")
            for row in dns_rows:
                print(f"  {row['dns_query']:<30}: {row['count']} queries")

        print("=================================================================\n")
    finally:
        conn.close()
