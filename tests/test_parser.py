from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, Ether, ARP
from packetpilot.parser import parse_packet

def test_tcp_syn_ack():
    ether_layer = Ether()
    ip_layer = IP(src="10.0.0.1", dst="10.0.0.2")
    tcp_layer = TCP(sport=1234, dport=80, flags="SA")
    pkt = ether_layer / ip_layer / tcp_layer
    
    info = parse_packet(pkt)
    
    assert info.protocol == "TCP"
    assert info.src_port == 1234
    assert info.dst_port == 80
    assert info.tcp_flags == "SYN, ACK"

def test_udp():
    ip_layer = IP(src="1.1.1.1", dst="2.2.2.2")
    udp_layer = UDP(sport=5000, dport=6000)
    pkt = ip_layer / udp_layer
    
    info = parse_packet(pkt)
    
    assert info.protocol == "UDP"

def test_dns_query():
    ip_layer = IP(dst="8.8.8.8")
    udp_layer = UDP(dport=53)
    dns_qr = DNSQR(qname="example.com", qtype="A")
    dns_layer = DNS(rd=1, qd=dns_qr)
    pkt = ip_layer / udp_layer / dns_layer
    
    info = parse_packet(pkt)
    
    assert info.protocol == "DNS"
    assert info.dns_query == "example.com"
    assert info.dns_qtype == "A"

def test_icmp():
    pkt = IP() / ICMP()
    info = parse_packet(pkt)
    assert info.protocol == "ICMP"

def test_arp():
    arp_layer = ARP(psrc="192.168.1.1", pdst="192.168.1.2")
    pkt = Ether() / arp_layer
    
    info = parse_packet(pkt)
    
    assert info.protocol == "ARP"

def test_non_ip_packet_does_not_crash():
    pkt = Ether()
    info = parse_packet(pkt)
    assert info.protocol == "OTHER"