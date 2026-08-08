"""Packet capture engine.

Provides a thin wrapper around Scapy for two capture sources:

* **Live capture** from a named network interface (requires elevated
  privileges on most platforms).
* **Offline capture** by reading a previously recorded ``.pcap`` file, which
  needs no special privileges and is what the unit tests exercise.

The public entry point is :class:`PacketSniffer`. A command-line interface is
also exposed via ``python -m capture.sniffer`` (see :func:`main`).
"""

from __future__ import annotations

import argparse
import errno
import signal
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from scapy.error import Scapy_Exception

if TYPE_CHECKING:
    from types import FrameType

# Type alias for a per-packet callback. Scapy packets are ``scapy.packet.Packet``
# instances, but we keep the annotation loose so the callback signature does not
# leak Scapy internals to callers who only need ``len(pkt)`` / ``pkt.time``.
PacketCallback = Callable[[object], None]

# Exit code used when capture cannot start because of insufficient privileges.
EXIT_PERMISSION = 2


class PrivilegeError(RuntimeError):
    """Raised when live capture is attempted without sufficient privileges."""


@dataclass
class CaptureStats:
    """Running totals accumulated while a capture is in progress.

    Attributes:
        packet_count: Number of packets seen so far.
        byte_count: Total wire length (in bytes) of all packets seen so far.
    """

    packet_count: int = 0
    byte_count: int = 0

    def record(self, length: int) -> None:
        """Account for a single packet of ``length`` bytes."""
        self.packet_count += 1
        self.byte_count += length


@dataclass
class PacketSniffer:
    """Capture packets from a live interface or a ``.pcap`` file.

    Exactly one capture source should be configured: ``interface`` for live
    capture, or ``pcap_path`` for offline reading. If both are supplied,
    ``pcap_path`` takes precedence (offline mode).

    Args:
        interface: Name of the network interface to capture from (live mode).
        pcap_path: Path to a ``.pcap`` file to read (offline mode).
        bpf_filter: Optional BPF-style capture filter (e.g. ``"tcp port 80"``).
        count: Stop after this many packets. ``0`` (the default) means capture
            until stopped.
        callback: Optional function invoked once per captured packet. It
            receives the raw Scapy packet.
    """

    interface: str | None = None
    pcap_path: str | None = None
    bpf_filter: str | None = None
    count: int = 0
    callback: PacketCallback | None = None

    stats: CaptureStats = field(default_factory=CaptureStats, init=False)
    _stop_requested: bool = field(default=False, init=False)

    def _handle_packet(self, packet: object) -> None:
        """Update stats and invoke the user callback for one packet."""
        self.stats.record(len(packet))  # type: ignore[arg-type]
        if self.callback is not None:
            self.callback(packet)

    def _should_stop(self, _packet: object) -> bool:
        """Predicate passed to Scapy so an external stop request halts sniffing."""
        return self._stop_requested

    def request_stop(self) -> None:
        """Ask an in-progress live capture to stop at the next opportunity."""
        self._stop_requested = True

    def read_pcap(self) -> CaptureStats:
        """Read all packets from :attr:`pcap_path` and return capture stats.

        Returns:
            The accumulated :class:`CaptureStats`.

        Raises:
            ValueError: If no ``pcap_path`` was configured.
            FileNotFoundError: If the file does not exist.
            Scapy_Exception: If the file is not a valid capture file.
        """
        if not self.pcap_path:
            msg = "read_pcap() requires pcap_path to be set"
            raise ValueError(msg)

        # Import lazily so importing this module stays cheap and so the
        # privilege-free offline path does not pull in live-capture machinery
        # until it is actually needed. Importing ``scapy.layers.all`` also
        # registers the link-layer type handlers, so ``PcapReader`` decodes
        # Ethernet/IP/TCP rather than falling back to opaque Raw packets.
        import scapy.layers.all  # noqa: F401
        from scapy.utils import PcapReader

        with PcapReader(self.pcap_path) as reader:
            for packet in reader:
                if self._stop_requested:
                    break
                self._handle_packet(packet)
                if self.count and self.stats.packet_count >= self.count:
                    break
        return self.stats

    def sniff_live(self) -> CaptureStats:
        """Capture packets live from :attr:`interface` and return capture stats.

        Returns:
            The accumulated :class:`CaptureStats`.

        Raises:
            ValueError: If no ``interface`` was configured.
            PrivilegeError: If capture fails because of insufficient privileges.
        """
        if not self.interface:
            msg = "sniff_live() requires interface to be set"
            raise ValueError(msg)

        from scapy.sendrecv import sniff

        try:
            sniff(
                iface=self.interface,
                filter=self.bpf_filter,
                prn=self._handle_packet,
                stop_filter=self._should_stop,
                count=self.count,
                store=False,
            )
        except PermissionError as exc:
            raise self._privilege_error() from exc
        except OSError as exc:
            # libpcap surfaces "Operation not permitted" as EPERM/EACCES here on
            # some platforms rather than as a Python PermissionError.
            if exc.errno in (errno.EPERM, errno.EACCES):
                raise self._privilege_error() from exc
            raise
        except Scapy_Exception as exc:
            # Scapy wraps some backend permission failures in its own exception.
            if "permitted" in str(exc).lower() or "permission" in str(exc).lower():
                raise self._privilege_error() from exc
            raise
        return self.stats

    def _privilege_error(self) -> PrivilegeError:
        """Build a :class:`PrivilegeError` with an actionable message."""
        msg = (
            f"Insufficient privileges to capture on interface '{self.interface}'. "
            "Live capture requires elevated privileges - try running with sudo "
            "(e.g. 'sudo python -m capture.sniffer --interface "
            f"{self.interface}'), or read from a .pcap file with --read instead."
        )
        return PrivilegeError(msg)

    def run(self) -> CaptureStats:
        """Dispatch to offline or live capture based on configured source."""
        if self.pcap_path:
            return self.read_pcap()
        return self.sniff_live()


def _format_packet(index: int, packet: object) -> str:
    """Render one captured packet as a single human-readable console line."""
    # ``packet.time`` is a Decimal/float epoch timestamp set by Scapy.
    timestamp = float(getattr(packet, "time", 0.0))
    length = len(packet)  # type: ignore[arg-type]
    summary = packet.summary() if hasattr(packet, "summary") else ""
    return f"[{index:>6}] ts={timestamp:.6f} len={length:>5}B  {summary}"


def _install_signal_handlers(sniffer: PacketSniffer) -> None:
    """Wire SIGINT/SIGTERM to request a clean stop of ``sniffer``."""

    def _handler(_signum: int, _frame: FrameType | None) -> None:
        print("\nStop requested, shutting down capture...", file=sys.stderr)
        sniffer.request_stop()

    signal.signal(signal.SIGINT, _handler)
    # SIGTERM is not available on all platforms (e.g. some Windows configs).
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handler)


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct the argument parser for the CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="capture.sniffer",
        description="Capture network packets from an interface or a .pcap file.",
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "-i",
        "--interface",
        help="Network interface to capture from (live mode; needs privileges).",
    )
    source.add_argument(
        "-r",
        "--read",
        dest="pcap_path",
        metavar="FILE",
        help="Read packets from a .pcap file instead of live capture.",
    )
    parser.add_argument(
        "-f",
        "--filter",
        dest="bpf_filter",
        default=None,
        help='BPF capture filter, e.g. "tcp port 80" (live mode).',
    )
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=0,
        help="Stop after N packets (0 = unlimited).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: capture packets and print count/metadata to console.

    Args:
        argv: Optional argument list (defaults to ``sys.argv[1:]``).

    Returns:
        Process exit code (``0`` on success, ``EXIT_PERMISSION`` on privilege
        failure, ``1`` on other capture errors).
    """
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    printed = 0

    def _print_packet(packet: object) -> None:
        nonlocal printed
        print(_format_packet(printed, packet))
        printed += 1

    sniffer = PacketSniffer(
        interface=args.interface,
        pcap_path=args.pcap_path,
        bpf_filter=args.bpf_filter,
        count=args.count,
        callback=_print_packet,
    )
    _install_signal_handlers(sniffer)

    if args.pcap_path:
        print(f"Reading packets from {args.pcap_path} ...", file=sys.stderr)
    else:
        print(f"Capturing on interface {args.interface} (Ctrl-C to stop) ...", file=sys.stderr)

    try:
        stats = sniffer.run()
    except PrivilegeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_PERMISSION
    except FileNotFoundError:
        print(f"error: no such file: {args.pcap_path}", file=sys.stderr)
        return 1
    except (Scapy_Exception, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(
        f"\nCaptured {stats.packet_count} packets, {stats.byte_count} bytes total.",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
