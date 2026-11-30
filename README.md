# PacketPilot - Network Packet Capture and Inspection

PacketPilot is a Python-based command-line tool for capturing and inspecting network packets in real time and analyzing existing PCAP files. Built using Scapy and Rich, it provides a terminal-based interface for exploring network traffic and understanding network protocols.

## Features

- Real-time network packet capture
- PCAP file analysis
- Protocol-based packet filtering
- Source and destination IP filtering
- Port-based filtering
- Network interface selection
- Berkeley Packet Filter (BPF) support
- Formatted terminal output
- Packet capture statistics and summaries

## Tech Stack

- Python
- Scapy
- Rich
- Pytest

## Installation

Clone the repository:

```bash
git clone https://github.com/Arjun-Sriram-001/Network-Packet-Capture-and-Inspection.git
cd Network-Packet-Capture-and-Inspection
```

Create and activate a virtual environment:

**Windows**

```bash
python -m venv .venv
.venv\Scripts\activate
```

**Linux / macOS**

```bash
python -m venv .venv
source .venv/bin/activate
```

Install PacketPilot:

```bash
pip install -e .
```

## Usage

Display available commands:

```bash
packetpilot --help
```

List available network interfaces:

```bash
packetpilot --list-ifaces
```

Capture packets from a network interface:

```bash
packetpilot -i eth0
```

Capture a specific number of packets:

```bash
packetpilot -i eth0 -c 100
```

Filter packets by protocol:

```bash
packetpilot -i eth0 -p tcp
```

Filter packets by IP address:

```bash
packetpilot -i eth0 --ip 192.168.1.10
```

Filter packets by port:

```bash
packetpilot -i eth0 --port 443
```

Apply a BPF filter:

```bash
packetpilot -i eth0 --bpf "tcp port 443"
```

Analyze packets from a PCAP file:

```bash
packetpilot -r capture.pcap
```

Analyze a limited number of packets from a PCAP file:

```bash
packetpilot -r capture.pcap -c 50
```

Replace `eth0` with the network interface available on your system.

## Supported Protocols

- TCP
- UDP
- ICMP
- DNS
- ARP

## Output

PacketPilot displays packet information such as:

- Timestamp
- Source and destination IP addresses
- Protocol
- Source and destination ports
- Packet size
- Protocol-specific information

It also provides a summary containing packet counts, protocol statistics, and total bytes processed.

## Permissions

Live packet capture may require administrator or root privileges.

On Linux:

```bash
sudo packetpilot -i eth0
```

On Windows, run the terminal as Administrator and ensure the required packet capture driver is installed.

## Running Tests

Run the test suite using:

```bash
pytest
```

## Learning Objectives

This project explores practical concepts in:

- Computer networking
- TCP/IP communication
- Network packet structure
- Protocol analysis
- Packet capture and filtering
- Python network programming
- Cybersecurity fundamentals

## Disclaimer

PacketPilot is intended for educational purposes and authorized network analysis only. Capture and inspect network traffic only on systems and networks you own or have explicit permission to analyze.

## Author

**Arjun Sriram**

[GitHub Profile](https://github.com/Arjun-Sriram-001)

## License

This project is available for educational and personal use. A formal license can be added to define reuse and distribution permissions.
