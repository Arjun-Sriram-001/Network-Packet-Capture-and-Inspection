import pytest
from unittest.mock import patch, MagicMock
from packetpilot.cli import build_parser, main
from packetpilot.models import FilterSpec


def test_build_parser():
    parser = build_parser()
    assert parser.prog == "packetpilot"


def test_parser_defaults():
    parser = build_parser()
    args = parser.parse_args([])
    assert args.iface is None
    assert args.count == 0
    assert args.protocol is None
    assert args.ip is None
    assert args.port is None
    assert args.read is None
    assert args.list_ifaces is False
    assert args.bpf is None


def test_parser_protocol_choices():
    parser = build_parser()
    for proto in ["tcp", "udp", "icmp", "dns", "arp"]:
        args = parser.parse_args(["-p", proto])
        assert args.protocol == proto


def test_parser_invalid_protocol():
    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["-p", "invalid"])


def test_parser_list_ifaces():
    parser = build_parser()
    args = parser.parse_args(["--list-ifaces"])
    assert args.list_ifaces is True


def test_parser_read_pcap():
    parser = build_parser()
    args = parser.parse_args(["-r", "test.pcap"])
    assert args.read == "test.pcap"


def test_parser_count():
    parser = build_parser()
    args = parser.parse_args(["-c", "100"])
    assert args.count == 100


def test_parser_ip_filter():
    parser = build_parser()
    args = parser.parse_args(["--ip", "8.8.8.8"])
    assert args.ip == "8.8.8.8"


def test_parser_port_filter():
    parser = build_parser()
    args = parser.parse_args(["--port", "443"])
    assert args.port == 443


def test_parser_bpf_filter():
    parser = build_parser()
    args = parser.parse_args(["--bpf", "tcp port 80"])
    assert args.bpf == "tcp port 80"


@patch("packetpilot.cli.capture.list_interfaces")
def test_main_list_ifaces(mock_list_ifaces, capsys):
    mock_list_ifaces.return_value = ["eth0", "eth1", "lo"]
    exit_code = main(["--list-ifaces"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "eth0" in captured.out
    assert "eth1" in captured.out
    assert "lo" in captured.out


@patch("packetpilot.cli.capture.capture_pcap")
def test_main_read_pcap(mock_capture_pcap, capsys):
    mock_info = MagicMock()
    mock_info.protocol = "TCP"
    mock_info.src_ip = "10.0.0.1"
    mock_info.dst_ip = "10.0.0.2"
    mock_info.src_port = 1234
    mock_info.dst_port = 80
    mock_info.size = 60
    mock_info.tcp_flags = None
    mock_info.dns_query = None
    mock_info.dns_qtype = None
    mock_info.timestamp = 1699999999.0

    def fake_capture_pcap(path, callback, count=0):
        callback(mock_info)
    
    mock_capture_pcap.side_effect = fake_capture_pcap

    exit_code = main(["-r", "tests/data/sample.pcap", "-p", "tcp"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "Capture Summary" in captured.out


@patch("packetpilot.cli.capture.capture_pcap")
def test_main_read_pcap_file_not_found(mock_capture_pcap, capsys):
    mock_capture_pcap.side_effect = FileNotFoundError("test.pcap")
    exit_code = main(["-r", "nonexistent.pcap"])
    assert exit_code == 1
    captured = capsys.readouterr()
    assert "File not found" in captured.err


@patch("packetpilot.cli.capture.capture_live")
def test_main_permission_error(mock_capture_live, capsys):
    mock_capture_live.side_effect = PermissionError("Permission denied")
    exit_code = main(["-i", "eth0"])
    assert exit_code == 1
    captured = capsys.readouterr()
    assert "Permission denied" in captured.err


@patch("packetpilot.cli.capture.capture_live")
def test_main_os_error(mock_capture_live, capsys):
    mock_capture_live.side_effect = OSError("Interface not found")
    exit_code = main(["-i", "invalid"])
    assert exit_code == 1
    captured = capsys.readouterr()
    assert "Capture error" in captured.err


@patch("packetpilot.cli.capture.capture_live")
def test_main_keyboard_interrupt(mock_capture_live, capsys):
    mock_capture_live.side_effect = KeyboardInterrupt()
    exit_code = main(["-i", "eth0"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "Capture Summary" in captured.out


@patch("packetpilot.cli.capture.capture_pcap")
def test_main_filter_protocol(mock_capture_pcap, capsys):
    mock_info = MagicMock()
    mock_info.protocol = "UDP"
    mock_info.src_ip = "10.0.0.1"
    mock_info.dst_ip = "10.0.0.2"
    mock_info.src_port = 5000
    mock_info.dst_port = 6000
    mock_info.size = 60
    mock_info.tcp_flags = None
    mock_info.dns_query = None
    mock_info.dns_qtype = None
    mock_info.timestamp = 1699999999.0

    def fake_capture_pcap(path, callback, count=0):
        callback(mock_info)
    
    mock_capture_pcap.side_effect = fake_capture_pcap

    exit_code = main(["-r", "tests/data/sample.pcap", "-p", "tcp"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "Total" in captured.out


@patch("packetpilot.cli.capture.capture_pcap")
def test_main_filter_ip(mock_capture_pcap, capsys):
    mock_info = MagicMock()
    mock_info.protocol = "TCP"
    mock_info.src_ip = "10.0.0.1"
    mock_info.dst_ip = "10.0.0.2"
    mock_info.src_port = 1234
    mock_info.dst_port = 80
    mock_info.size = 60
    mock_info.tcp_flags = None
    mock_info.dns_query = None
    mock_info.dns_qtype = None
    mock_info.timestamp = 1699999999.0

    def fake_capture_pcap(path, callback, count=0):
        callback(mock_info)
    
    mock_capture_pcap.side_effect = fake_capture_pcap

    exit_code = main(["-r", "tests/data/sample.pcap", "--ip", "10.0.0.1"])
    assert exit_code == 0


@patch("packetpilot.cli.capture.capture_pcap")
def test_main_filter_port(mock_capture_pcap, capsys):
    mock_info = MagicMock()
    mock_info.protocol = "TCP"
    mock_info.src_ip = "10.0.0.1"
    mock_info.dst_ip = "10.0.0.2"
    mock_info.src_port = 1234
    mock_info.dst_port = 80
    mock_info.size = 60
    mock_info.tcp_flags = None
    mock_info.dns_query = None
    mock_info.dns_qtype = None
    mock_info.timestamp = 1699999999.0

    def fake_capture_pcap(path, callback, count=0):
        callback(mock_info)
    
    mock_capture_pcap.side_effect = fake_capture_pcap

    exit_code = main(["-r", "tests/data/sample.pcap", "--port", "80"])
    assert exit_code == 0


@patch("packetpilot.cli.capture.capture_pcap")
def test_main_output_sqlite(mock_capture_pcap, tmp_path, capsys):
    from scapy.layers.inet import IP, TCP
    pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80)

    def fake_capture_pcap(path, callback, count=0):
        callback(pkt)

    mock_capture_pcap.side_effect = fake_capture_pcap

    db_path = str(tmp_path / "cli_test.db")
    exit_code = main(["-r", "tests/data/sample.pcap", "--output", "sqlite", "--output-file", db_path])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "Session saved to SQLite" in captured.out


@patch("packetpilot.cli.print_db_summary")
def test_main_db_summary(mock_print_summary):
    exit_code = main(["--db-summary", "dummy.db"])
    assert exit_code == 0
    mock_print_summary.assert_called_once_with("dummy.db")