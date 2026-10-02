from __future__ import annotations
import argparse
import sys

from .models import FilterSpec
from .filters import matches
from .parser import parse_packet
from .display import PacketDisplay
from . import capture


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="packetpilot",
        description="Capture and inspect network packets.",
    )
    p.add_argument("-i", "--iface", help="Network interface (default: system default)")
    p.add_argument("-c", "--count", type=int, default=0, help="Stop after N packets (0 = unlimited)")
    p.add_argument("-p", "--protocol", choices=["tcp", "udp", "icmp", "dns", "arp"], help="Filter by protocol")
    p.add_argument("--ip", help="Filter by IP (source or destination)")
    p.add_argument("--port", type=int, help="Filter by port (source or destination)")
    p.add_argument("-r", "--read", metavar="PCAP", help="Read from pcap file instead of live capture")
    p.add_argument("--list-ifaces", action="store_true", help="List interfaces and exit")
    p.add_argument("--bpf", help="Raw BPF filter for live capture")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_ifaces:
        for name in capture.list_interfaces():
            print(name)
        return 0

    spec = FilterSpec(
        protocol=args.protocol.upper() if args.protocol else None,
        ip=args.ip,
        port=args.port,
    )
    display = PacketDisplay()
    shown = 0

    def on_packet(pkt):
        nonlocal shown
        try:
            info = parse_packet(pkt)
        except Exception:
            return
        if matches(info, spec):
            display.add(info)
            shown += 1

    try:
        if args.read:
            capture.capture_pcap(args.read, on_packet, args.count)
        else:
            capture.capture_live(args.iface, args.count, on_packet, args.bpf)
    except PermissionError:
        print("Permission denied. Run with sudo/Administrator.", file=sys.stderr)
        return 1
    except FileNotFoundError:
        print(f"File not found: {args.read}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"Capture error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass

    display.summary()
    return 0


if __name__ == "__main__":
    sys.exit(main())