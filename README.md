# PacketPilot

A high-performance network packet capture and inspection tool with multiprocessing support, plugin-based deep packet inspection (DPI), and multiple capture backends.

## Features

- **Multiple Capture Backends**: Scapy (default), PyShark (tshark/Wireshark), PCAPy (libpcap)
- **Multiprocessing Pipeline**: Producer-consumer architecture with configurable worker pools
- **Plugin System**: Extensible DPI via setuptools entry points
- **Built-in Protocol Parsers**: HTTP, TLS (SNI), DHCP, FTP
- **Multiple Output Formats**: Rich terminal, JSON Lines, PCAP, SQLite (persistent metrics & packets)
- **Real-Time Cyber Web Dashboard**: Modern animated UI with WebSockets, donut protocol breakdown, throughput graphs, and Wireshark-style layer tree & raw hex inspection
- **Flexible Filtering**: Protocol, IP, port, BPF filters
- **Live & PCAP Capture**: Real-time or offline analysis

## Installation

```bash
# Basic installation
pip install -e .

# With Web Dashboard and performance backends
pip install -e .[web]
pip install -e .[all]
```

### System Dependencies

| Backend | Linux | Windows | macOS |
|---------|-------|---------|-------|
| scapy | ✓ | ✓ | ✓ |
| pyshark | `apt install tshark` | Wireshark installer | `brew install wireshark` |
| pcapy | `apt install libpcap-dev` | Npcap (WinPcap compat) | `brew install libpcap` |

## Quick Start

```bash
# Launch the real-time Cyber Web Dashboard
packetpilot --web

# Launch Web Dashboard on custom port or interface
packetpilot --web --web-port 8080 -i eth0

# List network interfaces
packetpilot --list-ifaces

# Live capture (requires admin/root)
sudo packetpilot -i eth0 -c 100

# Live capture with HTTP/TLS parsing, 4 workers
sudo packetpilot -i eth0 --backend scapy --workers 4 --plugins http,tls -c 100

# Read from PCAP file
packetpilot -r capture.pcap

# JSON output for processing
packetpilot -r capture.pcap --output json | jq .

# Save captured traffic to persistent SQLite database
packetpilot -r capture.pcap --output sqlite --output-file traffic.db

# View summary analytics of an SQLite database
packetpilot --db-summary traffic.db

# Save enriched packets to new PCAP
packetpilot -r capture.pcap --output pcap --output-file enriched.pcap

# Filter by protocol/port/IP
packetpilot -r capture.pcap -p tcp --port 443 --ip 8.8.8.8
```

## Command Reference

```
packetpilot [OPTIONS]

Capture Options:
  -i, --iface IFACE       Network interface (default: system default)
  -c, --count COUNT       Stop after N packets (0 = unlimited)
  -r, --read PCAP         Read from pcap file instead of live capture
  --list-ifaces           List interfaces and exit
  --bpf BPF               Raw BPF filter (e.g., "tcp port 80")

Filtering:
  -p, --protocol PROTO    Filter by protocol (tcp, udp, icmp, dns, arp)
  --ip IP                 Filter by source or destination IP
  --port PORT             Filter by source or destination port

Backend & Performance:
  --backend BACKEND       Capture backend: scapy, pyshark, pcapy (default: scapy)
  --workers N             Parser worker processes (default: 4, ignored for pcapy)
  --queue-size N          Max queued packets (default: 10000)

Plugin System (DPI):
  --plugins LIST          Comma-separated plugins to enable (default: all)
  --no-plugins            Disable all DPI plugins

Output:
  --output FORMAT         Output format: rich, json, pcap, sqlite (default: rich)
  --output-file FILE      Output file path (for json/pcap/sqlite)
  --json-fields FIELDS    Comma-separated JSON fields to include
  --db-summary FILE       Show summary analytics of an SQLite database and exit

Web Dashboard:
  --web                   Launch the real-time Cyber Web Dashboard
  --web-host HOST         Host to bind web dashboard (default: 127.0.0.1)
  --web-port PORT         Port to bind web dashboard (default: 8000)
```

## Architecture

### Multiprocessing Pipeline

```
┌─────────────────┐    Queue[RawPacket]     ┌──────────────────┐
│ Capture Process │ ──────────────────────▶ │ Parser Workers   │ (N processes)
│ (selected       │                         │ (plugin system)  │
│  backend)       │                         └────────┬─────────┘
└─────────────────┘                                  │
                                              Queue[ParsedPacket]
                                                       ▼
                                              ┌──────────────────┐
                                              │ Display/Output   │ (main process)
                                              │ Filter + Writer  │
                                              └──────────────────┘
```

- **Capture Process**: Runs in main process (scapy) or dedicated thread (pyshark/pcapy)
- **Parser Workers**: Spawned via `multiprocessing` (spawn method), each loads plugins independently
- **Backpressure**: Bounded queues prevent memory exhaustion on high-throughput links

### Plugin System

Plugins are discovered via setuptools entry points (`packetpilot.parsers`):

```python
# Built-in plugins (auto-loaded):
http  # HTTP/1.x request/response parsing
tls   # TLS ClientHello SNI extraction
dhcp  # DHCP message type, offered IP, lease time
ftp   # FTP commands and responses

# Custom plugin example:
# 1. Create package with ProtocolPlugin subclass
# 2. Add to pyproject.toml:
#    [project.entry-points."packetpilot.parsers"]
#    myproto = "mypackage.plugins:MyProtoPlugin"
# 3. pip install -e .
```

Each plugin implements:
```python
class ProtocolPlugin(ABC):
    name: str              # "http", "tls", etc.
    layer4_protocol: str   # "TCP" or "UDP"
    default_ports: list[int]
    
    def can_parse(self, packet: PacketInfo, raw_bytes: bytes) -> bool
    def parse(self, packet: PacketInfo, raw_bytes: bytes) -> AppData
    def get_display_summary(self, app_data: AppData) -> str
```

### Capture Backends

| Backend | Speed | Protocols | Dependencies | Use Case |
|---------|-------|-----------|--------------|----------|
| **scapy** | Medium | All (via plugins) | Pure Python | Default, portable |
| **pcapy** | **Fastest** | L2-L4 only | libpcap + pcapy-ng | High-throughput capture |
| **pyshark** | Slow | **All (Wireshark)** | tshark (system) | Deep inspection, analysis |

### Output Formats

- **rich** (default): Colorized terminal table with live summary
- **json**: JSON Lines (one object per line), suitable for `jq`, log aggregation
- **pcap**: Standard PCAP with raw packets (enrichment not yet in PCAP metadata)

## Data Model

`PacketInfo` (returned by parser, passed to filters/display/writers):

```python
@dataclass
class PacketInfo:
    timestamp: float
    src_ip: Optional[str]
    dst_ip: Optional[str]
    protocol: str          # TCP, UDP, DNS, ICMP, ARP, HTTP, TLS, DHCP, FTP, OTHER
    src_port: Optional[int]
    dst_port: Optional[int]
    size: int
    tcp_flags: Optional[str]
    dns_query: Optional[str]
    dns_qtype: Optional[str]
    app_protocol: Optional[str]    # HTTP, TLS, DHCP, FTP
    app_data: Optional[AppData]    # Typed: HTTPInfo, TLSInfo, DHCPInfo, FTPInfo
```

## Examples

### HTTP Analysis
```bash
# Capture HTTP traffic, output JSON
sudo packetpilot -i eth0 --plugins http --output json -c 1000 | \
  jq 'select(.app_protocol=="HTTP") | {method, url, host, ua: .app_data.user_agent}'
```

### TLS SNI Monitoring
```bash
# Extract SNI from TLS ClientHello
sudo packetpilot -i eth0 --plugins tls --output json | \
  jq 'select(.app_protocol=="TLS") | {sni: .app_data.sni, version: .app_data.version}'
```

### DHCP Tracking
```bash
# Monitor DHCP lease assignments
sudo packetpilot -i eth0 --plugins dhcp -p udp --port 67
```

### High-Throughput Capture
```bash
# Maximum packet rate (no DPI, pcapy backend)
sudo packetpilot -i eth0 --backend pcapy --no-plugins --output pcap --output-file dump.pcap
```

## Development

```bash
# Run tests
python -m pytest tests/ -v

# Install dev dependencies
pip install -e .[dev]

# Code structure:
# src/packetpilot/
# ├── cli.py              # CLI entry point
# ├── models.py           # PacketInfo, FilterSpec, AppData types
# ├── parser.py           # Scapy packet → PacketInfo + plugin dispatch
# ├── filters.py          # Protocol/IP/port filtering
# ├── display.py          # Rich terminal output
# ├── capture/            # Backend implementations
# ├── parsing/            # Parser per backend
# ├── core/               # Pipeline, queues, worker pool
# ├── plugins/            # Plugin registry + builtins
# └── output/             # Output writers
```

## Extending with Custom Plugins

1. Create a plugin class:
```python
# myplugin.py
from packetpilot.plugins.base import ProtocolPlugin
from packetpilot.models import PacketInfo, AppData
from dataclasses import dataclass

@dataclass
class MyProtoInfo:
    field1: str
    field2: int
    def summary(self) -> str: return f"MyProto {self.field1}"

class MyProtoPlugin(ProtocolPlugin):
    name = "myproto"
    layer4_protocol = "TCP"
    default_ports = [12345]
    
    def can_parse(self, packet: PacketInfo, raw_bytes: bytes) -> bool:
        return b"MYPROTO" in raw_bytes[:10]
    
    def parse(self, packet: PacketInfo, raw_bytes: bytes) -> AppData:
        return MyProtoInfo(field1="value", field2=42)
```

2. Register via entry point in `pyproject.toml`:
```toml
[project.entry-points."packetpilot.parsers"]
myproto = "myplugin:MyProtoPlugin"
```

3. Install and use:
```bash
pip install -e ./myplugin
packetpilot --plugins myproto
```

## Performance Notes

- **Scapy backend**: ~50-100K pps single-threaded, scales with `--workers`
- **PCAPy backend**: ~500K-1M+ pps (kernel-level capture)
- **PyShark backend**: ~10-20K pps (tshark subprocess overhead)
- **Queue size**: Increase `--queue-size` for bursty traffic
- **Plugins**: Disable with `--no-plugins` for maximum throughput

## License

MIT