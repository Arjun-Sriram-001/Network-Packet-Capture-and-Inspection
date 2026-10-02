from unittest.mock import MagicMock, patch
from packetpilot.display import PacketDisplay
from packetpilot.models import PacketInfo


def test_display_add_tcp_packet():
    mock_console = MagicMock()
    display = PacketDisplay(console=mock_console)
    
    info = PacketInfo(
        timestamp=1699999999.0,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        protocol="TCP",
        src_port=1234,
        dst_port=80,
        size=60,
        tcp_flags="SYN,ACK",
    )
    display.add(info)
    
    assert display.counts["TCP"] == 1
    assert display.total_bytes == 60
    mock_console.print.assert_called()


def test_display_add_dns_packet():
    mock_console = MagicMock()
    display = PacketDisplay(console=mock_console)
    
    info = PacketInfo(
        timestamp=1699999999.0,
        src_ip="10.0.0.1",
        dst_ip="8.8.8.8",
        protocol="DNS",
        src_port=5353,
        dst_port=53,
        size=80,
        dns_query="example.com",
        dns_qtype="A",
    )
    display.add(info)
    
    assert display.counts["DNS"] == 1
    assert display.total_bytes == 80
    mock_console.print.assert_called()


def test_display_add_udp_packet():
    mock_console = MagicMock()
    display = PacketDisplay(console=mock_console)
    
    info = PacketInfo(
        timestamp=1699999999.0,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        protocol="UDP",
        src_port=5000,
        dst_port=6000,
        size=100,
    )
    display.add(info)
    
    assert display.counts["UDP"] == 1
    assert display.total_bytes == 100


def test_display_summary():
    mock_console = MagicMock()
    display = PacketDisplay(console=mock_console)
    
    display.counts["TCP"] = 5
    display.counts["UDP"] = 3
    display.counts["DNS"] = 2
    display.total_bytes = 1000
    
    display.summary()
    
    mock_console.print.assert_called()


def test_display_color_mapping():
    mock_console = MagicMock()
    display = PacketDisplay(console=mock_console)
    
    for proto, expected_color in [
        ("TCP", "cyan"),
        ("UDP", "green"),
        ("DNS", "magenta"),
        ("ICMP", "yellow"),
        ("ARP", "blue"),
        ("OTHER", "white"),
        ("UNKNOWN", "white"),
    ]:
        info = PacketInfo(
            timestamp=1699999999.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol=proto,
            src_port=None,
            dst_port=None,
            size=60,
        )
        display.add(info)
        call_args = mock_console.print.call_args[0][0]
        assert f"[{expected_color}]" in call_args


def test_display_header_printed():
    mock_console = MagicMock()
    PacketDisplay(console=mock_console)
    
    mock_console.print.assert_called()
    header_call = mock_console.print.call_args[0][0]
    assert "TIME" in header_call
    assert "SRC IP" in header_call
    assert "DST IP" in header_call
    assert "PROTO" in header_call