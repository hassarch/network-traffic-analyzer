"""Network packet capture module.

This module provides functionality to capture network packets from live interfaces
or read from pcap files using Scapy.
"""

from __future__ import annotations

import os
import signal
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

from scapy.all import AsyncSniffer, Packet, PcapReader

if TYPE_CHECKING:
    import argparse
    from collections.abc import Callable
    from contextlib import AbstractContextManager

    from analysis.stats import TrafficStats


@dataclass
class CaptureStats:
    """Statistics for packet capture session."""

    packets_captured: int = 0
    packets_dropped: int = 0
    bytes_captured: int = 0
    start_time: float = 0.0
    last_packet_time: float = 0.0


class PrivilegeError(Exception):
    """Raised when insufficient privileges for packet capture."""


class CaptureEngine:
    """Network packet capture engine.

    Supports both live capture from network interfaces and reading from pcap files.
    Handles privilege checking, signal handling for graceful shutdown, and provides
    basic capture statistics.
    """

    def __init__(
        self,
        interface: str | None = None,
        pcap_file: Path | None = None,
        packet_callback: Callable[[Packet], None] | None = None,
        filter_str: str = "",
        quiet: bool = False,
    ) -> None:
        """Initialize capture engine.

        Args:
            interface: Network interface name (e.g., 'eth0', 'en0'). Required for live capture.
            pcap_file: Path to pcap file to read. Mutually exclusive with interface.
            packet_callback: Function called for each captured packet.
            filter_str: BPF filter string (e.g., 'tcp port 80').
            quiet: Suppress informational stdout (INFO lines and the end-of-run
                statistics table). Errors are still written to stderr. Used when
                another component (e.g. the terminal dashboard) owns the screen.

        Raises:
            ValueError: If both or neither interface and pcap_file are provided.
        """
        if (interface is None) == (pcap_file is None):
            msg = "Must provide exactly one of: interface or pcap_file"
            raise ValueError(msg)

        self.interface = interface
        self.pcap_file = pcap_file
        self.packet_callback = packet_callback
        self.filter_str = filter_str
        self.quiet = quiet

        self.stats = CaptureStats()
        self.sniffer: AsyncSniffer | None = None
        self._running = False
        self._setup_signal_handlers()

    def _log(self, message: str) -> None:
        """Write an informational line to stdout unless in quiet mode.

        Errors always go to stderr directly and are never suppressed; only
        these advisory INFO/statistics lines are gated, so a component that
        owns the screen (e.g. the terminal dashboard) can silence them.

        Args:
            message: The line to print.
        """
        if not self.quiet:
            print(message)

    def _setup_signal_handlers(self) -> None:
        """Set up signal handlers for graceful shutdown."""
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

    def _signal_handler(self, signum: int, _frame: object) -> None:
        """Handle shutdown signals.

        Args:
            signum: Signal number.
            _frame: Current stack frame (unused).
        """
        self._log(f"\n[INFO] Received signal {signum}, stopping capture...")
        self.stop()

    @staticmethod
    def check_privileges() -> bool:
        """Check if running with sufficient privileges for packet capture.

        Returns:
            True if running with root/admin privileges, False otherwise.
        """
        return os.geteuid() == 0

    @staticmethod
    def require_privileges() -> None:
        """Check privileges and exit with error message if insufficient.

        Raises:
            PrivilegeError: If not running with sufficient privileges.
        """
        if not CaptureEngine.check_privileges():
            msg = (
                "Packet capture requires root/administrator privileges.\n"
                "Please run with sudo:\n"
                "  sudo python -m capture.sniffer --interface <interface>"
            )
            raise PrivilegeError(msg)

    def _packet_handler(self, packet: Packet) -> None:
        """Internal packet handler that updates stats and calls user callback.

        Args:
            packet: Captured packet.
        """
        self.stats.packets_captured += 1
        self.stats.bytes_captured += len(packet)
        self.stats.last_packet_time = time.time()

        if self.packet_callback:
            try:
                self.packet_callback(packet)
            except Exception as e:
                print(f"[ERROR] Error in packet callback: {e}", file=sys.stderr)

    def start_live_capture(self) -> None:
        """Start capturing packets from live network interface.

        Raises:
            PrivilegeError: If insufficient privileges.
            RuntimeError: If capture is already running.
        """
        if self._running:
            msg = "Capture already running"
            raise RuntimeError(msg)

        if self.interface is None:
            msg = "No interface specified for live capture"
            raise ValueError(msg)

        self.require_privileges()

        self._log(f"[INFO] Starting capture on interface: {self.interface}")
        if self.filter_str:
            self._log(f"[INFO] Using BPF filter: {self.filter_str}")

        self.stats.start_time = time.time()
        self._running = True

        # Use AsyncSniffer for non-blocking capture
        self.sniffer = AsyncSniffer(
            iface=self.interface,
            prn=self._packet_handler,
            filter=self.filter_str if self.filter_str else None,
            store=False,  # Don't store packets in memory
        )

        self.sniffer.start()
        from datetime import timezone

        now = datetime.now(tz=timezone.utc)
        self._log(f"[INFO] Capture started at {now.strftime('%Y-%m-%d %H:%M:%S')}")

    def read_pcap_file(self) -> None:
        """Read and process packets from a pcap file.

        Raises:
            FileNotFoundError: If pcap file doesn't exist.
            RuntimeError: If capture is already running.
        """
        if self._running:
            msg = "Capture already running"
            raise RuntimeError(msg)

        if self.pcap_file is None:
            msg = "No pcap file specified"
            raise ValueError(msg)

        if not self.pcap_file.exists():
            msg = f"Pcap file not found: {self.pcap_file}"
            raise FileNotFoundError(msg)

        self._log(f"[INFO] Reading packets from: {self.pcap_file}")
        self.stats.start_time = time.time()
        self._running = True

        try:
            with PcapReader(str(self.pcap_file)) as pcap_reader:
                for packet in pcap_reader:
                    if not self._running:
                        break
                    self._packet_handler(packet)

            elapsed = time.time() - self.stats.start_time
            self._log(f"\n[INFO] Finished reading pcap file in {elapsed:.2f} seconds")
            self.print_stats()

        except Exception as e:
            print(f"[ERROR] Error reading pcap file: {e}", file=sys.stderr)
            raise
        finally:
            self._running = False

    def stop(self) -> None:
        """Stop packet capture and print final statistics."""
        if not self._running:
            return

        self._running = False

        if self.sniffer:
            self.sniffer.stop()
            self.sniffer = None

        self._log("\n[INFO] Capture stopped")
        self.print_stats()

    def print_stats(self) -> None:
        """Print capture statistics.

        Suppressed entirely in quiet mode (the terminal dashboard renders its
        own totals), so a live screen is never corrupted by this table.
        """
        if self.quiet:
            return

        elapsed = time.time() - self.stats.start_time if self.stats.start_time > 0 else 0

        print("\n" + "=" * 60)
        print("CAPTURE STATISTICS")
        print("=" * 60)
        print(f"Packets captured:  {self.stats.packets_captured:,}")
        print(f"Bytes captured:    {self.stats.bytes_captured:,}")
        print(f"Duration:          {elapsed:.2f} seconds")

        if elapsed > 0:
            pps = self.stats.packets_captured / elapsed
            mbps = (self.stats.bytes_captured * 8) / (elapsed * 1_000_000)
            print(f"Packets/second:    {pps:.2f}")
            print(f"Throughput:        {mbps:.2f} Mbps")

        print("=" * 60)

    def is_running(self) -> bool:
        """Check if capture is currently running.

        Returns:
            True if capture is active, False otherwise.
        """
        return self._running


def print_packet_info(packet: Packet) -> None:
    """Print a parsed one-line summary for a captured packet.

    Uses :func:`capture.parser.parse_packet` to extract protocol and endpoint
    details. Falls back to a minimal length-only line if the packet cannot be
    parsed (malformed/truncated), so verbose mode never crashes a capture.

    Args:
        packet: Packet to display.
    """
    from capture.parser import parse_packet

    event = parse_packet(packet)
    if event is None:
        print(f"[unparsed] {len(packet)} bytes")
        return
    print(event.summary())


def _build_callback(
    *,
    verbose: bool,
    stats_engine: TrafficStats | None,
    anomaly_detector: object | None = None,
    packet_collector: list[Packet] | None = None,
    lock: AbstractContextManager[object] | None = None,
) -> Callable[[Packet], None] | None:
    """Compose a per-packet callback for the requested output modes.

    Parses each packet exactly once and fans the result out to the enabled
    consumers (verbose printing and/or the statistics engine). Returns ``None``
    when neither mode is active so the capture engine skips the callback
    entirely.

    Args:
        verbose: Print a one-line summary per packet.
        stats_engine: If given, feed each parsed event into this engine.
        anomaly_detector: If given, feed each parsed event for anomaly detection.
        packet_collector: If given, collect raw packets for later export.
        lock: If given, the statistics update is performed while holding this
            context manager. Used by the live dashboard so the capture thread's
            writes don't race the UI thread's snapshot reads.

    Returns:
        A callback suitable for ``CaptureEngine(packet_callback=...)``, or
        ``None`` if no per-packet work is needed.
    """
    if (
        not verbose
        and stats_engine is None
        and anomaly_detector is None
        and packet_collector is None
    ):
        return None

    from capture.parser import parse_packet

    def _callback(packet: Packet) -> None:
        # Collect raw packet first if requested
        if packet_collector is not None:
            packet_collector.append(packet)

        event = parse_packet(packet)
        if event is None:
            if verbose:
                print(f"[unparsed] {len(packet)} bytes")
            return
        if verbose:
            print(event.summary())
        if stats_engine is not None:
            if lock is not None:
                with lock:
                    stats_engine.update(event)
            else:
                stats_engine.update(event)
        if anomaly_detector is not None:
            alerts = anomaly_detector.process_packet(event)
            for alert in alerts:
                print(f"[ALERT] {alert}", file=sys.stderr)

    return _callback


def _create_anomaly_detector() -> object:
    """Create and configure an anomaly detector from config defaults.

    Returns:
        Configured AnomalyDetector instance.
    """
    from analysis.anomaly_detector import AnomalyDetector

    return AnomalyDetector(
        port_scan_threshold=15,
        port_scan_window_sec=5.0,
        traffic_spike_multiplier=3.0,
        failed_connection_threshold=10,
        failed_connection_window_sec=10.0,
    )


def _print_anomaly_summary(anomaly_detector: object) -> None:
    """Print summary of detected anomalies.

    Args:
        anomaly_detector: AnomalyDetector instance with alerts.
    """
    alerts = anomaly_detector.get_recent_alerts(limit=10)
    if alerts:
        print(f"\nRecent Alerts ({len(alerts)}):")
        for alert in alerts:
            print(f"  {alert}")
    else:
        print("\nNo anomalies detected.")


def _run_with_dashboard(args: argparse.Namespace) -> None:
    """Run a capture with the live terminal dashboard attached.

    Capture runs on a background thread (the async sniffer for live interfaces,
    a worker thread for pcap replay) while the dashboard repaints on the main
    thread. A single lock serializes the capture thread's stats writes against
    the dashboard's snapshot reads.

    Args:
        args: Parsed CLI arguments (expects ``interface``/``pcap``/``filter``).
    """
    import threading

    from analysis.stats import StatsSnapshot, TrafficStats
    from dashboard.terminal_ui import RICH_AVAILABLE, TerminalDashboard

    if not RICH_AVAILABLE:
        print(
            "[ERROR] --dashboard requires the 'rich' package. "
            "Install it with: pip install -e '.[terminal]'",
            file=sys.stderr,
        )
        sys.exit(1)

    stats_engine = TrafficStats()
    lock = threading.Lock()

    # Set up anomaly detection if requested
    anomaly_detector = _create_anomaly_detector() if args.detect_anomalies else None

    # Set up packet collection for export if requested
    collected_packets: list[Packet] = []

    callback = _build_callback(
        verbose=False,
        stats_engine=stats_engine,
        anomaly_detector=anomaly_detector,
        packet_collector=collected_packets if args.output else None,
        lock=lock,
    )

    def _provider() -> StatsSnapshot:
        with lock:
            return stats_engine.snapshot()

    try:
        engine = CaptureEngine(
            interface=args.interface,
            pcap_file=args.pcap,
            packet_callback=callback,
            filter_str=args.filter,
            quiet=True,
        )

        reader: threading.Thread | None = None
        if args.interface:
            engine.start_live_capture()
            # The async sniffer flips _running; drive the UI off it directly.
            should_continue = engine.is_running
        else:
            # Offline replay is blocking, so run it on a worker thread and drive
            # the UI off the thread's liveness. is_alive() is True from the
            # moment start() returns until the read finishes, which avoids the
            # startup race where _running isn't set yet.
            reader = threading.Thread(target=engine.read_pcap_file, daemon=True)
            reader.start()
            should_continue = reader.is_alive

        dashboard = TerminalDashboard(_provider)
        try:
            dashboard.run(should_continue=should_continue)
        except KeyboardInterrupt:
            pass
        finally:
            engine.stop()
            # Ensure every packet is folded into the stats before we summarize.
            if reader is not None:
                reader.join(timeout=5.0)

    except PrivilegeError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)

    # The dashboard runs on the alternate screen and is cleared on exit; print a
    # persistent summary so the run leaves a readable record behind.
    print()
    print(stats_engine.summary())
    if anomaly_detector is not None:
        _print_anomaly_summary(anomaly_detector)

    # Export packets if output path specified
    if args.output and collected_packets:
        _export_packets(collected_packets, args.output, args.export_filter or "")

    # Export alerts if requested (dashboard mode)
    _export_alerts_if_requested(args, anomaly_detector)


def _export_alerts_if_requested(args: argparse.Namespace, anomaly_detector: object | None) -> None:
    """Export alerts to file if requested.

    Args:
        args: Parsed command-line arguments.
        anomaly_detector: AnomalyDetector instance or None.
    """
    if not args.export_alerts:
        return

    if anomaly_detector is None:
        print(
            "[WARNING] --export-alerts requires --detect-anomalies",
            file=sys.stderr,
        )
        return

    from analysis.alert_exporter import export_alerts

    alerts = anomaly_detector.get_recent_alerts()
    if alerts:
        try:
            export_alerts(alerts, args.export_alerts, format=args.alert_format)
            print(f"[INFO] Exported {len(alerts):,} alerts to {args.export_alerts}")
        except Exception as e:
            print(f"[ERROR] Failed to export alerts: {e}", file=sys.stderr)
    else:
        print("[INFO] No alerts to export")


def _export_packets(packets: list[Packet], output_path: Path, filter_expr: str = "") -> None:
    """Export collected packets to pcap file.

    Args:
        packets: List of packets to export.
        output_path: Path to output pcap file.
        filter_expr: Optional filter expression to apply before export.
    """
    from storage.pcap_writer import write_pcap

    # Apply filter if specified
    if filter_expr:
        from analysis.filter_engine import FilterEngine
        from capture.parser import parse_packet

        # Parse packets to PacketEvents for filtering
        packet_events = [parse_packet(pkt) for pkt in packets]

        # Filter packet events
        engine = FilterEngine(filter_expr)
        filtered_events = engine.filter_packets(packet_events)

        # Build lookup set for filtered packet timestamps
        filtered_timestamps = {evt.timestamp for evt in filtered_events}

        # Filter original packets by matching timestamps
        packets = [pkt for pkt in packets if pkt.time in filtered_timestamps]

        print(
            f"[INFO] Filter '{filter_expr}' matched {len(packets):,} "
            f"packets (filtered out {len(filtered_events) - len(packets):,})"
        )

    try:
        count = write_pcap(packets, output_path)
        print(f"\n[INFO] Exported {count:,} packets to {output_path}")
    except Exception as e:
        print(f"[ERROR] Failed to export packets: {e}", file=sys.stderr)


def main() -> None:  # noqa: PLR0915
    """CLI entry point for packet capture."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Network Traffic Analyzer - Packet Capture",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Capture from interface
  sudo python -m capture.sniffer --interface eth0

  # Capture with BPF filter
  sudo python -m capture.sniffer --interface eth0 --filter "tcp port 80"

  # Read from pcap file (no sudo required)
  python -m capture.sniffer --pcap sample.pcap

  # Capture with packet details
  sudo python -m capture.sniffer --interface eth0 --verbose

  # Print aggregated traffic statistics at the end
  python -m capture.sniffer --pcap sample.pcap --stats

  # Live terminal dashboard (real-time protocol/talker/flow view)
  sudo python -m capture.sniffer --interface eth0 --dashboard

  # Capture with anomaly detection
  sudo python -m capture.sniffer --interface eth0 --detect-anomalies --stats

  # Dashboard with anomaly detection
  sudo python -m capture.sniffer --interface eth0 --dashboard --detect-anomalies

  # Export captured packets to pcap file
  sudo python -m capture.sniffer --interface eth0 --output capture.pcap

  # Export filtered traffic
  sudo python -m capture.sniffer --interface eth0 --filter "tcp port 80" --output http.pcap

  # Re-export from pcap with new filter
  python -m capture.sniffer --pcap input.pcap --filter "host 192.168.1.1" --output filtered.pcap

  # Export alerts to JSON
  sudo python -m capture.sniffer --interface eth0 --detect-anomalies --export-alerts alerts.json

  # Export alerts to CSV
  python -m capture.sniffer --pcap sample.pcap --detect-anomalies \\
    --export-alerts alerts.csv --alert-format csv

  # Export alerts to Markdown report
  python -m capture.sniffer --pcap sample.pcap --detect-anomalies \\
    --export-alerts report.md --alert-format markdown

  # Export only TCP traffic on port 80
  sudo python -m capture.sniffer --interface eth0 --output web.pcap \\
    --export-filter "protocol == TCP and dst_port == 80"

  # Export large packets (over 1000 bytes)
  python -m capture.sniffer --pcap sample.pcap --output large.pcap \\
    --export-filter "length > 1000"

  # Export traffic from specific IP
  python -m capture.sniffer --pcap sample.pcap --output filtered.pcap \\
    --export-filter "src_ip == 192.168.1.100"
        """,
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "-i",
        "--interface",
        type=str,
        help="Network interface to capture from (e.g., eth0, en0)",
    )
    group.add_argument(
        "-p",
        "--pcap",
        type=Path,
        help="Pcap file to read",
    )

    parser.add_argument(
        "-f",
        "--filter",
        type=str,
        default="",
        help="BPF filter string (e.g., 'tcp port 80')",
    )

    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print packet details",
    )

    parser.add_argument(
        "-s",
        "--stats",
        action="store_true",
        help="Aggregate traffic statistics and print a summary at the end",
    )

    parser.add_argument(
        "-d",
        "--dashboard",
        action="store_true",
        help="Show a real-time terminal dashboard (implies --stats; requires 'rich')",
    )

    parser.add_argument(
        "-a",
        "--detect-anomalies",
        action="store_true",
        help="Enable anomaly detection (port scans, traffic spikes, failed connections)",
    )

    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Export captured packets to pcap file",
    )

    parser.add_argument(
        "--export-alerts",
        type=Path,
        help="Export detected alerts to file (requires --detect-anomalies)",
    )

    parser.add_argument(
        "--alert-format",
        type=str,
        choices=["json", "csv", "markdown", "md"],
        default="json",
        help="Format for alert export (default: json)",
    )

    parser.add_argument(
        "--export-filter",
        type=str,
        help=(
            "Filter expression for packet export. Examples: 'protocol == TCP', "
            "'dst_port in [80, 443]', 'length > 1000'"
        ),
    )

    args = parser.parse_args()

    if args.dashboard:
        _run_with_dashboard(args)
        return

    # Build the traffic-stats engine only if requested.
    stats_engine: TrafficStats | None = None
    if args.stats:
        from analysis.stats import TrafficStats

        stats_engine = TrafficStats()

    # Set up anomaly detection if requested
    anomaly_detector = _create_anomaly_detector() if args.detect_anomalies else None

    # Set up packet collection for export if requested
    collected_packets: list[Packet] = []

    callback = _build_callback(
        verbose=args.verbose,
        stats_engine=stats_engine,
        anomaly_detector=anomaly_detector,
        packet_collector=collected_packets if args.output else None,
    )

    try:
        engine = CaptureEngine(
            interface=args.interface,
            pcap_file=args.pcap,
            packet_callback=callback,
            filter_str=args.filter,
        )

        if args.interface:
            engine.start_live_capture()
            # Keep running until interrupted
            try:
                while engine.is_running():
                    time.sleep(1)
            except KeyboardInterrupt:
                pass
        else:
            engine.read_pcap_file()

    except PrivilegeError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)

    if stats_engine is not None:
        print()
        print(stats_engine.summary())

    if anomaly_detector is not None:
        _print_anomaly_summary(anomaly_detector)

    # Export packets if output path specified
    if args.output and collected_packets:
        _export_packets(collected_packets, args.output, args.export_filter or "")

    # Export alerts if requested
    _export_alerts_if_requested(args, anomaly_detector)


if __name__ == "__main__":
    main()
