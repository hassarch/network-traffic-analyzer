"""Traffic statistics and aggregation engine.

This module consumes normalized :class:`~capture.parser.PacketEvent` records and
maintains rolling, incrementally-updated statistics about the traffic seen so
far. It is deliberately decoupled from packet *capture*: it takes events in and
produces stats out, so it can be unit-tested with synthetic event sequences and
no live traffic.

What it tracks:

* Totals: packet and byte counts, overall and broken down by protocol.
* Top talkers: source/destination IPs ranked by bytes transferred.
* Top ports: destination ports ranked by number of distinct connections.
* Flows: active connections keyed by a direction-independent 5-tuple, with a
  coarse TCP state machine and per-flow packet/byte counters.
* Rolling rate: packets/bytes per second over a sliding time window, driven by
  *event* timestamps (not wall-clock) so results are deterministic and testable.

Design note: all counters update incrementally in :meth:`TrafficStats.update`
(O(1) amortized per packet aside from the bounded rolling-window deque), so the
engine can keep up with a live capture without periodic full recalculation.
"""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable

    from capture.parser import PacketEvent

# Default rolling window for live-rate calculations (PRD: "last 60 seconds").
DEFAULT_WINDOW_SECONDS = 60.0

# TCP flag names (as produced by capture.parser.format_tcp_flags) we care about
# for the flow state machine.
_SYN = "SYN"
_ACK = "ACK"
_FIN = "FIN"
_RST = "RST"


def _flags_set(tcp_flags: str | None) -> frozenset[str]:
    """Split a comma-separated TCP flag string into a set of flag names."""
    if not tcp_flags:
        return frozenset()
    return frozenset(tcp_flags.split(","))


@dataclass
class Flow:
    """A single network connection, keyed by a direction-independent 5-tuple.

    Traffic in both directions (A->B and B->A) is aggregated into one flow so a
    connection appears once in the flows table. ``src_*`` fields record the
    endpoint that was seen *first* (the initiator, for TCP), giving a stable
    orientation for display.

    Attributes:
        src_ip: Initiator IP (first endpoint seen).
        dst_ip: Responder IP.
        src_port: Initiator transport port (``None`` for portless protocols).
        dst_port: Responder transport port.
        protocol: Transport/label protocol (``"TCP"``, ``"UDP"``, ``"ICMP"``...).
        start_time: Timestamp of the first packet in the flow.
        last_seen: Timestamp of the most recent packet in the flow.
        packet_count: Total packets counted in either direction.
        byte_count: Total bytes counted in either direction.
        state: Coarse connection state (see :meth:`update_state`).
    """

    src_ip: str | None
    dst_ip: str | None
    src_port: int | None
    dst_port: int | None
    protocol: str
    start_time: float
    last_seen: float
    packet_count: int = 0
    byte_count: int = 0
    state: str = "NEW"

    @property
    def flow_id(self) -> str:
        """Stable, direction-independent identifier for this flow."""
        return flow_key(self.src_ip, self.src_port, self.dst_ip, self.dst_port, self.protocol)

    def update_state(self, flags: frozenset[str]) -> None:
        """Advance the coarse TCP state machine from an observed packet.

        The state machine is intentionally simple (it does not track sequence
        numbers or direction): it recognizes handshake, teardown, and reset,
        which is enough for a connections table.

        Args:
            flags: TCP flag names on this packet.
        """
        if self.protocol != "TCP":
            # Non-TCP "flows" (UDP/ICMP) are treated as active until evicted.
            self.state = "ACTIVE"
            return

        if _RST in flags:
            self.state = "RESET"
            return
        if _FIN in flags:
            # Either side starting teardown moves us to CLOSING; a later FIN
            # from the other side (or any further packet) closes it.
            self.state = "CLOSED" if self.state == "CLOSING" else "CLOSING"
            return
        if _SYN in flags and _ACK in flags:
            self.state = "ESTABLISHED"
            return
        if _SYN in flags:
            # SYN with no ACK: connection attempt from the initiator.
            self.state = "SYN_SENT"
            return
        if _ACK in flags and self.state in {"SYN_SENT", "NEW"}:
            # Completes the 3-way handshake (final ACK).
            self.state = "ESTABLISHED"

    def as_dict(self) -> dict[str, Any]:
        """Return a plain ``dict`` representation of the flow."""
        return {
            "flow_id": self.flow_id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "start_time": self.start_time,
            "last_seen": self.last_seen,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "state": self.state,
        }


def flow_key(
    src_ip: str | None,
    src_port: int | None,
    dst_ip: str | None,
    dst_port: int | None,
    protocol: str,
) -> str:
    """Build a direction-independent key for a 5-tuple.

    The two ``(ip, port)`` endpoints are sorted so that a packet and its reply
    map to the same key, letting both directions aggregate into one flow.

    Returns:
        A stable string key of the form ``"proto|epA|epB"``.
    """
    a = (str(src_ip), src_port if src_port is not None else -1)
    b = (str(dst_ip), dst_port if dst_port is not None else -1)
    lo, hi = sorted((a, b))
    return f"{protocol}|{lo[0]}:{lo[1]}|{hi[0]}:{hi[1]}"


@dataclass
class StatsSnapshot:
    """An immutable point-in-time view of the engine's statistics.

    Everything the dashboard needs is precomputed here so rendering does not
    reach into the live engine while it is being mutated by the capture thread.
    """

    total_packets: int
    total_bytes: int
    protocol_packets: dict[str, int]
    protocol_bytes: dict[str, int]
    top_talkers: list[tuple[str, int]]
    top_ports: list[tuple[int, int]]
    active_flows: list[dict[str, Any]]
    packets_per_second: float
    bytes_per_second: float
    window_seconds: float

    def as_dict(self) -> dict[str, Any]:
        """Return a plain ``dict`` representation (handy for JSON/API)."""
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "protocol_packets": self.protocol_packets,
            "protocol_bytes": self.protocol_bytes,
            "top_talkers": self.top_talkers,
            "top_ports": self.top_ports,
            "active_flows": self.active_flows,
            "packets_per_second": self.packets_per_second,
            "bytes_per_second": self.bytes_per_second,
            "window_seconds": self.window_seconds,
        }


class TrafficStats:
    """Incremental aggregator over a stream of :class:`PacketEvent` records.

    Feed events in with :meth:`update` (or :meth:`update_many`) and read stats
    out with the accessor methods or :meth:`snapshot`. The engine holds no
    references to Scapy or the capture layer; it depends only on the flat
    ``PacketEvent`` fields.
    """

    def __init__(self, window_seconds: float = DEFAULT_WINDOW_SECONDS) -> None:
        """Initialize an empty stats engine.

        Args:
            window_seconds: Width of the sliding window used for live
                packet/byte-rate calculations.
        """
        self.window_seconds = window_seconds

        self.total_packets = 0
        self.total_bytes = 0

        self._protocol_packets: Counter[str] = Counter()
        self._protocol_bytes: Counter[str] = Counter()

        # Bytes attributed to each IP (as source or destination) for top talkers.
        self._talker_bytes: Counter[str] = Counter()

        # Distinct flows seen contacting each destination port, for top ports.
        self._port_flows: dict[int, set[str]] = {}

        self._flows: dict[str, Flow] = {}

        # (timestamp, length) of recent packets, for rolling-rate calculation.
        self._window: deque[tuple[float, int]] = deque()
        self._window_bytes = 0
        self._latest_ts: float = 0.0

    # -- ingestion ---------------------------------------------------------

    def update(self, event: PacketEvent) -> None:
        """Incorporate a single packet event into all statistics."""
        self.total_packets += 1
        self.total_bytes += event.length

        self._protocol_packets[event.protocol] += 1
        self._protocol_bytes[event.protocol] += event.length

        if event.src_ip is not None:
            self._talker_bytes[event.src_ip] += event.length
        if event.dst_ip is not None:
            self._talker_bytes[event.dst_ip] += event.length

        self._update_flow(event)
        self._update_window(event.timestamp, event.length)

    def update_many(self, events: Iterable[PacketEvent]) -> None:
        """Incorporate many events in order."""
        for event in events:
            self.update(event)

    def _update_flow(self, event: PacketEvent) -> None:
        """Create or update the flow this event belongs to."""
        # Only IP-based traffic forms a meaningful 5-tuple flow.
        if event.src_ip is None or event.dst_ip is None:
            return

        key = flow_key(
            event.src_ip,
            event.src_port,
            event.dst_ip,
            event.dst_port,
            event.protocol,
        )
        flow = self._flows.get(key)
        if flow is None:
            flow = Flow(
                src_ip=event.src_ip,
                dst_ip=event.dst_ip,
                src_port=event.src_port,
                dst_port=event.dst_port,
                protocol=event.protocol,
                start_time=event.timestamp,
                last_seen=event.timestamp,
            )
            self._flows[key] = flow

        flow.packet_count += 1
        flow.byte_count += event.length
        flow.last_seen = max(flow.last_seen, event.timestamp)
        flow.update_state(_flags_set(event.tcp_flags))

        # Attribute the connection to the responder's port for top-ports ranking.
        if event.dst_port is not None:
            self._port_flows.setdefault(event.dst_port, set()).add(key)

    def _update_window(self, timestamp: float, length: int) -> None:
        """Append to the rolling window and evict entries older than the window."""
        self._window.append((timestamp, length))
        self._window_bytes += length
        self._latest_ts = max(self._latest_ts, timestamp)

        cutoff = self._latest_ts - self.window_seconds
        while self._window and self._window[0][0] < cutoff:
            _, old_len = self._window.popleft()
            self._window_bytes -= old_len

    # -- accessors ---------------------------------------------------------

    def protocol_breakdown(self) -> dict[str, int]:
        """Packet counts per protocol, highest first."""
        return dict(self._protocol_packets.most_common())

    def protocol_byte_breakdown(self) -> dict[str, int]:
        """Byte counts per protocol, highest first."""
        return dict(self._protocol_bytes.most_common())

    def top_talkers(self, n: int = 10) -> list[tuple[str, int]]:
        """Top ``n`` IPs by total bytes (as source or destination)."""
        return self._talker_bytes.most_common(n)

    def top_ports(self, n: int = 10) -> list[tuple[int, int]]:
        """Top ``n`` destination ports by distinct connection count.

        Ties are broken by port number ascending for stable output.
        """
        ranked = sorted(
            ((port, len(flows)) for port, flows in self._port_flows.items()),
            key=lambda item: (-item[1], item[0]),
        )
        return ranked[:n]

    def active_flows(self, limit: int | None = None) -> list[Flow]:
        """Flows ordered by most recently seen.

        Args:
            limit: If given, return at most this many flows.
        """
        flows = sorted(self._flows.values(), key=lambda f: f.last_seen, reverse=True)
        return flows[:limit] if limit is not None else flows

    def flow_count(self) -> int:
        """Number of distinct flows tracked."""
        return len(self._flows)

    def packets_per_second(self) -> float:
        """Packet rate over the rolling window (0.0 if the window is empty)."""
        return len(self._window) / self.window_seconds if self._window else 0.0

    def bytes_per_second(self) -> float:
        """Byte rate over the rolling window (0.0 if the window is empty)."""
        return self._window_bytes / self.window_seconds if self._window else 0.0

    def snapshot(self, *, top_n: int = 10, flow_limit: int | None = 20) -> StatsSnapshot:
        """Capture a consistent point-in-time view of all statistics."""
        return StatsSnapshot(
            total_packets=self.total_packets,
            total_bytes=self.total_bytes,
            protocol_packets=self.protocol_breakdown(),
            protocol_bytes=self.protocol_byte_breakdown(),
            top_talkers=self.top_talkers(top_n),
            top_ports=self.top_ports(top_n),
            active_flows=[f.as_dict() for f in self.active_flows(flow_limit)],
            packets_per_second=self.packets_per_second(),
            bytes_per_second=self.bytes_per_second(),
            window_seconds=self.window_seconds,
        )

    def summary(self) -> str:
        """Return a compact multi-line text summary (for CLI/end-of-capture)."""
        lines = [
            "===== TRAFFIC STATISTICS =====",
            f"Total packets: {self.total_packets:,}",
            f"Total bytes:   {self.total_bytes:,}",
            f"Flows tracked: {self.flow_count():,}",
            (
                f"Rate (last {self.window_seconds:g}s): "
                f"{self.packets_per_second():.2f} pkt/s, "
                f"{self.bytes_per_second():.2f} B/s"
            ),
            "",
            "Protocols (by packets):",
        ]
        for proto, count in self.protocol_breakdown().items():
            byte_count = self._protocol_bytes[proto]
            lines.append(f"  {proto:<8} {count:>8,} pkts  {byte_count:>12,} B")

        lines.append("")
        lines.append("Top talkers (by bytes):")
        for ip, byte_count in self.top_talkers():
            lines.append(f"  {ip:<40} {byte_count:>12,} B")

        lines.append("")
        lines.append("Top ports (by connections):")
        for port, conns in self.top_ports():
            lines.append(f"  {port:<6} {conns:>6,} conns")

        return "\n".join(lines)
