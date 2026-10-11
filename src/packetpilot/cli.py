from __future__ import annotations
import argparse
import sys
import signal
import threading
from typing import Callable

from packetpilot.models import FilterSpec, PacketInfo
from packetpilot.filters import matches
from packetpilot.display import PacketDisplay
from packetpilot.plugins import registry
from packetpilot import capture
from packetpilot.capture import get_backend, list_backends
from packetpilot.parsing import get_parser
from packetpilot.output import get_writer
from packetpilot.output.sqlite_writer import print_db_summary
from packetpilot.core import Pipeline, PipelineConfig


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

    p.add_argument("--backend", choices=list_backends(), default="scapy", help="Capture backend")
    p.add_argument("--workers", type=int, default=4, help="Number of parser workers (default: 4)")
    p.add_argument("--queue-size", type=int, default=10000, help="Max queue size (default: 10000)")

    p.add_argument("--plugins", help="Comma-separated list of plugins to enable (default: all)")
    p.add_argument("--no-plugins", action="store_true", help="Disable all DPI plugins")

    p.add_argument("--output", choices=["rich", "json", "pcap", "sqlite"], default="rich", help="Output format")
    p.add_argument("--output-file", help="Output file path (for json/pcap/sqlite)")
    p.add_argument("--json-fields", help="Comma-separated JSON fields to include")
    p.add_argument("--db-summary", help="Show summary report from an SQLite database file and exit")

    p.add_argument("--web", action="store_true", help="Launch the real-time Cyber Web Dashboard")
    p.add_argument("--web-host", default="127.0.0.1", help="Host for web dashboard (default: 127.0.0.1)")
    p.add_argument("--web-port", type=int, default=8000, help="Port for web dashboard (default: 8000)")

    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.web:
        from packetpilot.web import start_web_server
        start_web_server(
            host=args.web_host,
            port=args.web_port,
            iface=args.iface,
            pcap=args.read,
            db_file=args.output_file or "packetpilot.db",
        )
        return 0

    if args.db_summary:
        print_db_summary(args.db_summary)
        return 0

    enabled_plugins = None
    if args.no_plugins:
        enabled_plugins = []
    elif args.plugins:
        enabled_plugins = [p.strip() for p in args.plugins.split(",")]

    registry.load(enabled_plugins)

    if args.list_ifaces:
        for name in capture.list_interfaces():
            print(name)
        return 0

    spec = FilterSpec(
        protocol=args.protocol.upper() if args.protocol else None,
        ip=args.ip,
        port=args.port,
    )

    writer = get_writer(
        args.output,
        file=open(args.output_file, "w") if args.output_file and args.output == "json" else None,
        filename=args.output_file if args.output in ("pcap", "sqlite") else None,
        fields=args.json_fields.split(",") if args.json_fields else None,
    )

    shown = 0
    stop_event = threading.Event()

    def on_packet(info: PacketInfo, raw_bytes: bytes) -> None:
        nonlocal shown
        if stop_event.is_set():
            return
        if matches(info, spec):
            writer.write(info, raw_bytes)
            shown += 1
            if args.count > 0 and shown >= args.count:
                stop_event.set()

    def signal_handler(signum, frame):
        stop_event.set()

    signal.signal(signal.SIGINT, signal_handler)

    pipeline_config = PipelineConfig(
        num_workers=args.workers if args.backend != "pcapy" else 1,
        queue_size=args.queue_size,
        use_plugins=not args.no_plugins,
    )

    parser = get_parser(args.backend)

    def parse_func(packet, use_plugins):
        return parser.parse(packet, use_plugins)

    if args.backend == "scapy":
        import packetpilot.capture as capture_module
        try:
            if args.read:
                def file_callback(packet):
                    if stop_event.is_set():
                        return
                    raw = parser.get_raw_bytes(packet)
                    info = parse_func(packet, pipeline_config.use_plugins)
                    on_packet(info, raw)

                capture_module.capture_pcap(args.read, file_callback, args.count)
            else:
                def live_callback(packet):
                    if stop_event.is_set():
                        return
                    info = parse_func(packet, pipeline_config.use_plugins)
                    raw = parser.get_raw_bytes(packet)
                    on_packet(info, raw)

                capture_module.capture_live(args.iface, args.count, live_callback, args.bpf)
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
    else:
        pipeline = Pipeline(pipeline_config, parse_func)
        input_queue, output_queue = pipeline.start()
        backend = get_backend(args.backend)

        try:
            if args.read:
                def file_callback(packet):
                    if stop_event.is_set():
                        return
                    raw = parser.get_raw_bytes(packet)
                    info = parse_func(packet, pipeline_config.use_plugins)
                    on_packet(info, raw)

                backend.read_pcap(args.read, file_callback, args.count)
            else:
                def live_callback(packet):
                    if stop_event.is_set():
                        return
                    try:
                        input_queue.put((packet, parser.get_raw_bytes(packet), 0.0), timeout=0.1)
                    except Exception:
                        pass

                def consumer():
                    while not stop_event.is_set():
                        result = pipeline.get_parsed(timeout=0.5)
                        if result:
                            info, raw_bytes = result
                            on_packet(info, raw_bytes)

                consumer_thread = threading.Thread(target=consumer, daemon=True)
                consumer_thread.start()

                backend.start_capture(args.iface, args.count, live_callback, args.bpf)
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
        finally:
            stop_event.set()
            pipeline.stop()

    writer.close()

    if args.output == "rich":
        if hasattr(writer, "summary"):
            writer.summary()
    elif args.output == "sqlite":
        print(f"Session saved to SQLite: {args.output_file or 'packetpilot.db'} ({shown} packets)")

    return 0


if __name__ == "__main__":
    sys.exit(main())