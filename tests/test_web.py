import pytest
from unittest.mock import patch
from fastapi.testclient import TestClient

from packetpilot.web.app import create_app, _format_packet_for_web
from packetpilot.models import PacketInfo, HTTPInfo
from packetpilot.cli import build_parser, main


def test_web_app_endpoints(tmp_path):
    db_file = str(tmp_path / "web_test.db")
    app = create_app(db_file=db_file)
    client = TestClient(app)

    # Test dashboard HTML endpoint
    res = client.get("/")
    assert res.status_code == 200
    assert "PacketPilot" in res.text
    assert "LIVE CAPTURE" in res.text

    # Test interfaces API
    res = client.get("/api/interfaces")
    assert res.status_code == 200
    assert "interfaces" in res.json()

    # Test history API
    res = client.get("/api/history")
    assert res.status_code == 200
    assert "sessions" in res.json()

    # Test db-summary API
    res = client.get("/api/db-summary")
    assert res.status_code == 200
    assert "total_sessions" in res.json()
    assert "total_packets" in res.json()

    # Test save-session API
    sample_packet = {
        "timestamp": 1000.0,
        "src_ip": "192.168.1.1",
        "dst_ip": "8.8.8.8",
        "protocol": "TCP",
        "src_port": 1234,
        "dst_port": 80,
        "size": 60,
    }
    res = client.post("/api/save-session", json={"packets": [sample_packet]})
    assert res.status_code == 200
    assert res.json()["status"] == "ok"
    assert res.json()["saved_packets"] == 1

    # Verify db-summary now reports 1 session
    res = client.get("/api/db-summary")
    assert res.status_code == 200
    assert res.json()["total_sessions"] == 1
    assert res.json()["total_packets"] == 1


def test_format_packet_for_web():
    info = PacketInfo(
        timestamp=1000.0,
        src_ip="192.168.1.1",
        dst_ip="8.8.8.8",
        protocol="TCP",
        src_port=1234,
        dst_port=80,
        size=100,
        tcp_flags="PA",
        app_protocol="HTTP",
        app_data=HTTPInfo(method="GET", url="/test"),
    )
    raw = b"\x45\x00\x00\x64"

    formatted = _format_packet_for_web(info, raw)
    assert formatted["src_ip"] == "192.168.1.1"
    assert formatted["dst_ip"] == "8.8.8.8"
    assert formatted["protocol"] == "TCP"
    assert formatted["summary"] == "GET /test"
    assert "45 00 00 64" in formatted["raw_hex"]


def test_cli_web_parser():
    parser = build_parser()
    args = parser.parse_args(["--web", "--web-port", "9000", "--web-host", "0.0.0.0"])
    assert args.web is True
    assert args.web_port == 9000
    assert args.web_host == "0.0.0.0"


@patch("packetpilot.web.start_web_server")
def test_cli_main_web_trigger(mock_start_web):
    exit_code = main(["--web"])
    assert exit_code == 0
    mock_start_web.assert_called_once()
