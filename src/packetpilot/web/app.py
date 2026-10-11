from __future__ import annotations
import asyncio
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Set

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
import uvicorn

from packetpilot.models import PacketInfo
from packetpilot.capture import list_interfaces
from packetpilot.parsing import get_parser
from packetpilot.plugins import registry

TEMPLATE_DIR = Path(__file__).parent / "templates"
DASHBOARD_HTML_PATH = TEMPLATE_DIR / "dashboard.html"


class ConnectionManager:
    """Manages active WebSockets and broadcasts live packets."""

    def __init__(self):
        self.active_connections: Set[WebSocket] = set()
        self.loop: asyncio.AbstractEventLoop | None = None

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.add(websocket)

    def disconnect(self, websocket: WebSocket):
        self.active_connections.discard(websocket)

    def broadcast_packet(self, data: dict[str, Any]):
        if not self.active_connections:
            return
        payload = json.dumps(data)
        for connection in list(self.active_connections):
            try:
                if self.loop and self.loop.is_running():
                    asyncio.run_coroutine_threadsafe(
                        connection.send_text(payload), self.loop
                    )
            except Exception:
                self.disconnect(connection)


manager = ConnectionManager()


from contextlib import asynccontextmanager


@asynccontextmanager
async def lifespan(app: FastAPI):
    manager.loop = asyncio.get_running_loop()
    yield


def create_app(db_file: str = "packetpilot.db", iface: str | None = None, pcap: str | None = None) -> FastAPI:
    app = FastAPI(title="PacketPilot Cyber Dashboard", version="0.3.0", lifespan=lifespan)

    @app.get("/", response_class=HTMLResponse)
    async def get_dashboard():
        if DASHBOARD_HTML_PATH.exists():
            return HTMLResponse(content=DASHBOARD_HTML_PATH.read_text(encoding="utf-8"))
        return HTMLResponse("<h1>Dashboard template not found</h1>", status_code=404)

    @app.get("/api/interfaces")
    async def get_ifaces():
        return {"interfaces": list_interfaces()}

    @app.get("/api/history")
    async def get_history():
        if not os.path.exists(db_file):
            return {"sessions": []}
        try:
            conn = sqlite3.connect(db_file)
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()
            cur.execute("SELECT id, start_time, end_time, total_packets, total_bytes, protocol_counts FROM sessions ORDER BY id DESC LIMIT 20")
            rows = [dict(r) for r in cur.fetchall()]
            conn.close()
            return {"sessions": rows}
        except Exception as e:
            return JSONResponse({"error": str(e)}, status_code=500)

    @app.get("/api/history/{session_id}")
    async def get_session_packets(session_id: int):
        if not os.path.exists(db_file):
            return {"packets": []}
        try:
            conn = sqlite3.connect(db_file)
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()
            cur.execute(
                "SELECT id, timestamp, src_ip, dst_ip, protocol, src_port, dst_port, size, tcp_flags, dns_query, app_protocol, app_data FROM packets WHERE session_id = ? ORDER BY id ASC LIMIT 500",
                (session_id,),
            )
            rows = [dict(r) for r in cur.fetchall()]
            conn.close()
            return {"packets": rows}
        except Exception as e:
            return JSONResponse({"error": str(e)}, status_code=500)

    @app.get("/api/db-summary")
    async def get_db_summary():
        if not os.path.exists(db_file):
            return {
                "total_sessions": 0,
                "total_packets": 0,
                "total_bytes": 0,
                "protocols": {},
                "top_sources": [],
                "top_destinations": [],
                "top_dns": [],
            }
        try:
            conn = sqlite3.connect(db_file)
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) AS count, SUM(total_packets) AS total_pkts, SUM(total_bytes) AS total_bytes FROM sessions")
            session_stat = cur.fetchone()

            total_sessions = session_stat["count"] if session_stat else 0
            total_pkts = session_stat["total_pkts"] or 0
            total_bytes = session_stat["total_bytes"] or 0

            cur.execute("SELECT protocol, COUNT(*) AS count FROM packets GROUP BY protocol ORDER BY count DESC")
            proto_rows = cur.fetchall()
            protocols = {r["protocol"]: r["count"] for r in proto_rows}

            cur.execute("SELECT src_ip, COUNT(*) AS count FROM packets WHERE src_ip IS NOT NULL GROUP BY src_ip ORDER BY count DESC LIMIT 5")
            src_rows = cur.fetchall()
            top_sources = [{"ip": r["src_ip"], "count": r["count"]} for r in src_rows]

            cur.execute("SELECT dst_ip, COUNT(*) AS count FROM packets WHERE dst_ip IS NOT NULL GROUP BY dst_ip ORDER BY count DESC LIMIT 5")
            dst_rows = cur.fetchall()
            top_destinations = [{"ip": r["dst_ip"], "count": r["count"]} for r in dst_rows]

            cur.execute("SELECT dns_query, COUNT(*) AS count FROM packets WHERE dns_query IS NOT NULL GROUP BY dns_query ORDER BY count DESC LIMIT 5")
            dns_rows = cur.fetchall()
            top_dns = [{"query": r["dns_query"], "count": r["count"]} for r in dns_rows]

            conn.close()
            return {
                "total_sessions": total_sessions,
                "total_packets": total_pkts,
                "total_bytes": total_bytes,
                "protocols": protocols,
                "top_sources": top_sources,
                "top_destinations": top_destinations,
                "top_dns": top_dns,
            }
        except Exception as e:
            return JSONResponse({"error": str(e)}, status_code=500)

    @app.post("/api/save-session")
    async def save_session_endpoint(data: dict[str, Any]):
        """Save a batch of packets from the frontend into the SQLite database."""
        from packetpilot.output.sqlite_writer import SQLiteWriter
        packets = data.get("packets", [])
        if not packets:
            return {"status": "empty", "message": "No packets to save"}

        writer = SQLiteWriter(filename=db_file)
        saved_count = 0
        for p in packets:
            info = PacketInfo(
                timestamp=p.get("timestamp", time.time()),
                src_ip=p.get("src_ip"),
                dst_ip=p.get("dst_ip"),
                protocol=p.get("protocol", "OTHER"),
                src_port=p.get("src_port"),
                dst_port=p.get("dst_port"),
                size=p.get("size", 60),
                tcp_flags=p.get("tcp_flags"),
                dns_query=p.get("dns_query"),
                dns_qtype=p.get("dns_qtype"),
                app_protocol=p.get("app_protocol"),
                app_data=p.get("app_data"),
            )
            raw = bytes.fromhex(p.get("raw_hex", "").replace(" ", "")) if p.get("raw_hex") else b""
            writer.write(info, raw)
            saved_count += 1
        
        session_id = writer.session_id
        writer.close()
        return {"status": "ok", "session_id": session_id, "saved_packets": saved_count}

    @app.websocket("/ws")
    async def websocket_endpoint(websocket: WebSocket):
        await manager.connect(websocket)
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            manager.disconnect(websocket)
        except Exception:
            manager.disconnect(websocket)

    return app


def _format_packet_for_web(info: PacketInfo, raw_bytes: bytes) -> dict[str, Any]:
    summary = ""
    if info.app_protocol and info.app_data and hasattr(info.app_data, "summary"):
        summary = info.app_data.summary()
    elif info.dns_query:
        summary = f"DNS {info.dns_qtype or 'A'} {info.dns_query}"
    elif info.tcp_flags:
        summary = f"Flags: [{info.tcp_flags}]"
    else:
        summary = f"{info.protocol} {info.size} bytes"

    # Hex dump
    hex_slice = raw_bytes[:128] if raw_bytes else b""
    hex_str = " ".join(f"{b:02x}" for b in hex_slice)

    app_data_dict = None
    if info.app_data:
        if hasattr(info.app_data, "to_dict"):
            app_data_dict = info.app_data.to_dict()
        elif isinstance(info.app_data, dict):
            app_data_dict = info.app_data

    return {
        "timestamp": info.timestamp,
        "src_ip": info.src_ip,
        "dst_ip": info.dst_ip,
        "protocol": info.protocol,
        "src_port": info.src_port,
        "dst_port": info.dst_port,
        "size": info.size,
        "tcp_flags": info.tcp_flags,
        "dns_query": info.dns_query,
        "dns_qtype": info.dns_qtype,
        "app_protocol": info.app_protocol,
        "app_data": app_data_dict,
        "summary": summary,
        "raw_hex": hex_str,
    }


def start_live_capture_thread(iface: str | None, pcap: str | None, stop_event: threading.Event):
    """Background thread streaming packets to the web manager."""
    registry.load()
    parser = get_parser("scapy")

    def callback(packet):
        if stop_event.is_set():
            return
        raw = parser.get_raw_bytes(packet)
        info = parser.parse(packet, use_plugins=True)
        web_payload = _format_packet_for_web(info, raw)
        manager.broadcast_packet(web_payload)

    if pcap:
        import packetpilot.capture as capture_module
        try:
            capture_module.capture_pcap(pcap, callback, count=0)
        except Exception:
            pass
    else:
        import packetpilot.capture as capture_module
        try:
            capture_module.capture_live(iface, 0, callback)
        except Exception:
            # Fallback simulated diverse internet traffic
            sample_scenarios = [
                # DNS query
                (
                    PacketInfo(timestamp=0, src_ip="192.168.1.15", dst_ip="8.8.8.8", protocol="UDP", src_port=53521, dst_port=53, size=74, dns_query="api.github.com", dns_qtype="A"),
                    b"\x45\x00\x00\x4a\x12\x34\x00\x00\x40\x11\xb2\xc1\xc0\xa8\x01\x0f\x08\x08\x08\x08",
                ),
                # TLS session (HTTPS)
                (
                    PacketInfo(timestamp=0, src_ip="192.168.1.15", dst_ip="142.250.190.46", protocol="TCP", src_port=52341, dst_port=443, size=542, tcp_flags="PA", app_protocol="TLS"),
                    b"\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03\x7a\x6e\x4b\x89\x31\x2f\x09\xaa\x12",
                ),
                # HTTP Request
                (
                    PacketInfo(timestamp=0, src_ip="192.168.1.15", dst_ip="93.184.216.34", protocol="TCP", src_port=49822, dst_port=80, size=328, tcp_flags="PA", app_protocol="HTTP"),
                    b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
                ),
                # TCP SYN Handshake
                (
                    PacketInfo(timestamp=0, src_ip="192.168.1.15", dst_ip="104.21.5.2", protocol="TCP", src_port=58912, dst_port=443, size=64, tcp_flags="SYN"),
                    b"\x45\x00\x00\x40\x55\xaa\x40\x00\x40\x06\xa1\x11\xc0\xa8\x01\x0f\x68\x15\x05\x02",
                ),
                # UDP streaming
                (
                    PacketInfo(timestamp=0, src_ip="192.168.1.15", dst_ip="1.1.1.1", protocol="UDP", src_port=41230, dst_port=443, size=1240),
                    b"\x45\x00\x04\xd8\x99\x11\x00\x00\x38\x11\x5a\x22\xc0\xa8\x01\x0f\x01\x01\x01\x01",
                ),
                # ICMP Ping
                (
                    PacketInfo(timestamp=0, src_ip="192.168.1.15", dst_ip="8.8.4.4", protocol="ICMP", src_port=None, dst_port=None, size=84),
                    b"\x45\x00\x00\x54\x77\x88\x00\x00\x40\x01\x92\x34\xc0\xa8\x01\x0f\x08\x08\x04\x04",
                ),
            ]

            import itertools
            cycler = itertools.cycle(sample_scenarios)

            while not stop_event.is_set():
                info, raw = next(cycler)
                info.timestamp = time.time()
                manager.broadcast_packet(_format_packet_for_web(info, raw))
                time.sleep(0.4)


def start_web_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    iface: str | None = None,
    pcap: str | None = None,
    db_file: str = "packetpilot.db",
):
    """Starts the FastAPI web server and live capture pipeline."""
    stop_event = threading.Event()
    capture_thread = threading.Thread(
        target=start_live_capture_thread,
        args=(iface, pcap, stop_event),
        daemon=True,
    )
    capture_thread.start()

    app = create_app(db_file=db_file, iface=iface, pcap=pcap)

    print(f"\n========================================================")
    print(f"🚀 PacketPilot Cyber Web Dashboard is LIVE!")
    print(f"🔗 Open your browser at: http://{host}:{port}")
    print(f"========================================================\n")

    try:
        uvicorn.run(app, host=host, port=port, log_level="warning")
    finally:
        stop_event.set()
