from scapy.all import IP, TCP, Ether
from packetpilot.capture import process_packet


def test_process_packet_callback(capsys):
    ether_layer = Ether()
    ip_layer = IP(src="192.168.1.10", dst="192.168.1.1")
    tcp_layer = TCP(sport=443, dport=54321)
    pkt = ether_layer / ip_layer / tcp_layer

    process_packet(pkt)

    captured = capsys.readouterr()
    assert "Protocol: TCP" in captured.out
    assert "192.168.1.10 -> 192.168.1.1" in captured.out