import sqlite3
import json
from packetpilot.models import PacketInfo, HTTPInfo, TLSInfo
from packetpilot.output.sqlite_writer import SQLiteWriter, print_db_summary
from packetpilot.output import get_writer


def test_sqlite_writer_creation_and_write(tmp_path):
    db_file = str(tmp_path / "test_packets.db")
    writer = SQLiteWriter(filename=db_file, batch_size=2)

    p1 = PacketInfo(
        timestamp=1000.0,
        src_ip="192.168.1.10",
        dst_ip="93.184.216.34",
        protocol="TCP",
        src_port=54321,
        dst_port=80,
        size=120,
        tcp_flags="PA",
        app_protocol="HTTP",
        app_data=HTTPInfo(method="GET", url="/index.html", host="example.com", status_code=None),
    )
    p2 = PacketInfo(
        timestamp=1001.0,
        src_ip="192.168.1.10",
        dst_ip="8.8.8.8",
        protocol="UDP",
        src_port=53535,
        dst_port=53,
        size=65,
        dns_query="example.com",
        dns_qtype="A",
    )

    writer.write(p1, b"rawbytes1")
    writer.write(p2, b"rawbytes2")
    writer.close()

    # Verify database contents
    conn = sqlite3.connect(db_file)
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) FROM packets")
    assert cur.fetchone()[0] == 2

    cur.execute("SELECT COUNT(*) FROM sessions")
    assert cur.fetchone()[0] == 1

    cur.execute("SELECT total_packets, total_bytes, protocol_counts FROM sessions WHERE id = 1")
    session_row = cur.fetchone()
    assert session_row[0] == 2
    assert session_row[1] == 185
    proto_dict = json.loads(session_row[2])
    assert proto_dict["TCP"] == 1
    assert proto_dict["UDP"] == 1

    cur.execute("SELECT protocol, dst_port, dns_query, app_protocol, app_data FROM packets ORDER BY id")
    rows = cur.fetchall()
    assert rows[0][0] == "TCP"
    assert rows[0][1] == 80
    assert rows[0][3] == "HTTP"
    app_data = json.loads(rows[0][4])
    assert app_data["method"] == "GET"
    assert app_data["url"] == "/index.html"

    assert rows[1][0] == "UDP"
    assert rows[1][1] == 53
    assert rows[1][2] == "example.com"

    conn.close()


def test_sqlite_writer_via_get_writer(tmp_path):
    db_file = str(tmp_path / "factory.db")
    writer = get_writer("sqlite", filename=db_file)
    assert isinstance(writer, SQLiteWriter)
    writer.close()


def test_print_db_summary(tmp_path, capsys):
    db_file = str(tmp_path / "summary.db")
    writer = SQLiteWriter(filename=db_file)
    p = PacketInfo(
        timestamp=1000.0,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        protocol="TCP",
        src_port=1234,
        dst_port=80,
        size=60,
    )
    writer.write(p, b"")
    writer.close()

    print_db_summary(db_file)
    captured = capsys.readouterr()
    assert "Database Summary" in captured.out
    assert "Total Packets:    1" in captured.out
    assert "TCP" in captured.out
