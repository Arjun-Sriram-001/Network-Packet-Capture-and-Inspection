from scapy.all import sniff
from packetpilot.parser import parse_packet

def process_packet(packet):
    parsed_info = parse_packet(packet)
    print(f"[{parsed_info.timestamp}] Protocol: {parsed_info.protocol} | {parsed_info.src_ip} -> {parsed_info.dst_ip}")

def start_packet_capture(interface=None, packet_count=0):
    sniff(iface=interface, prn=process_packet, count=packet_count, store=False)