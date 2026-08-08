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
    from collections.abc import Callable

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
    ) -> None:
        """Initialize capture engine.

        Args:
            interface: Network interface name (e.g., 'eth0', 'en0'). Required for live capture.
            pcap_file: Path to pcap file to read. Mutually exclusive with interface.
            packet_callback: Function called for each captured packet.
            filter_str: BPF filter string (e.g., 'tcp port 80').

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

        self.stats = CaptureStats()
        self.sniffer: AsyncSniffer | None = None
        self._running = False
        self._setup_signal_handlers()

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
        print(f"\n[INFO] Received signal {signum}, stopping capture...")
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

        print(f"[INFO] Starting capture on interface: {self.interface}")
        if self.filter_str:
            print(f"[INFO] Using BPF filter: {self.filter_str}")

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
        print(f"[INFO] Capture started at {now.strftime('%Y-%m-%d %H:%M:%S')}")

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

        print(f"[INFO] Reading packets from: {self.pcap_file}")
        self.stats.start_time = time.time()
        self._running = True

        try:
            with PcapReader(str(self.pcap_file)) as pcap_reader:
                for packet in pcap_reader:
                    if not self._running:
                        break
                    self._packet_handler(packet)

            elapsed = time.time() - self.stats.start_time
            print(f"\n[INFO] Finished reading pcap file in {elapsed:.2f} seconds")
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

        print("\n[INFO] Capture stopped")
        self.print_stats()

    def print_stats(self) -> None:
        """Print capture statistics."""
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
) -> Callable[[Packet], None] | None:
    """Compose a per-packet callback for the requested output modes.

    Parses each packet exactly once and fans the result out to the enabled
    consumers (verbose printing and/or the statistics engine). Returns ``None``
    when neither mode is active so the capture engine skips the callback
    entirely.

    Args:
        verbose: Print a one-line summary per packet.
        stats_engine: If given, feed each parsed event into this engine.

    Returns:
        A callback suitable for ``CaptureEngine(packet_callback=...)``, or
        ``None`` if no per-packet work is needed.
    """
    if not verbose and stats_engine is None:
        return None

    from capture.parser import parse_packet

    def _callback(packet: Packet) -> None:
        event = parse_packet(packet)
        if event is None:
            if verbose:
                print(f"[unparsed] {len(packet)} bytes")
            return
        if verbose:
            print(event.summary())
        if stats_engine is not None:
            stats_engine.update(event)

    return _callback


def main() -> None:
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

    args = parser.parse_args()

    # Build the traffic-stats engine only if requested.
    stats_engine: TrafficStats | None = None
    if args.stats:
        from analysis.stats import TrafficStats

        stats_engine = TrafficStats()

    callback = _build_callback(verbose=args.verbose, stats_engine=stats_engine)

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


if __name__ == "__main__":
    main()
