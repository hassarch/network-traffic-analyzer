"""Unit tests for the statistics engine (:mod:`analysis.stats`).

The engine is decoupled from capture, so these tests build synthetic
:class:`~capture.parser.PacketEvent` records directly (no Scapy, no live
traffic) and assert on the aggregated output. Timestamps are injected
explicitly so rolling-window behavior is deterministic.
"""

from __future__ import annotations

from analysis.stats import DEFAULT_WINDOW_SECONDS, Flow, TrafficStats, flow_key
from capture.parser import PacketEvent


def ev(  # noqa: PLR0913 - a keyword-only test-data builder mirroring PacketEvent
    *,
    timestamp: float = 0.0,
    src_ip: str | None = "10.0.0.1",
    dst_ip: str | None = "10.0.0.2",
    src_port: int | None = 1234,
    dst_port: int | None = 80,
    protocol: str = "TCP",
    length: int = 100,
    tcp_flags: str | None = None,
    ttl: int | None = 64,
) -> PacketEvent:
    """Build a PacketEvent with sensible defaults for terse test setup."""
    return PacketEvent(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=length,
        tcp_flags=tcp_flags,
        ttl=ttl,
    )


class TestTotalsAndProtocols:
    """Totals and per-protocol breakdown."""

    def test_totals(self) -> None:
        stats = TrafficStats()
        stats.update(ev(length=100))
        stats.update(ev(length=250))
        assert stats.total_packets == 2
        assert stats.total_bytes == 350

    def test_protocol_breakdown_counts_and_order(self) -> None:
        stats = TrafficStats()
        stats.update_many(
            [
                ev(protocol="TCP", length=100),
                ev(protocol="TCP", length=100),
                ev(protocol="UDP", length=50),
                ev(protocol="DNS", length=80),
            ]
        )
        breakdown = stats.protocol_breakdown()
        assert breakdown["TCP"] == 2
        assert breakdown["UDP"] == 1
        assert breakdown["DNS"] == 1
        # most_common orders by count desc; TCP must be first.
        assert next(iter(breakdown)) == "TCP"

    def test_protocol_byte_breakdown(self) -> None:
        stats = TrafficStats()
        stats.update(ev(protocol="TCP", length=1000))
        stats.update(ev(protocol="UDP", length=50))
        assert stats.protocol_byte_breakdown() == {"TCP": 1000, "UDP": 50}


class TestTopTalkers:
    """Top talkers ranked by bytes, attributed to both endpoints."""

    def test_ranks_by_total_bytes(self) -> None:
        stats = TrafficStats()
        # 10.0.0.1 <-> 10.0.0.2: 100 + 100 bytes each direction.
        stats.update(ev(src_ip="10.0.0.1", dst_ip="10.0.0.2", length=100))
        stats.update(ev(src_ip="10.0.0.2", dst_ip="10.0.0.1", length=100))
        # A busy host 10.0.0.9 sending a lot.
        stats.update(ev(src_ip="10.0.0.9", dst_ip="10.0.0.5", length=5000))
        talkers = dict(stats.top_talkers())
        # 10.0.0.9 appears once as src (5000); 10.0.0.5 once as dst (5000).
        assert talkers["10.0.0.9"] == 5000
        assert talkers["10.0.0.5"] == 5000
        # 10.0.0.1 and .2 each appear as src once and dst once = 200.
        assert talkers["10.0.0.1"] == 200
        assert talkers["10.0.0.2"] == 200

    def test_respects_n_limit(self) -> None:
        stats = TrafficStats()
        for i in range(20):
            stats.update(ev(src_ip=f"10.0.0.{i}", dst_ip="10.0.1.1", length=i + 1))
        assert len(stats.top_talkers(5)) == 5

    def test_non_ip_packets_have_no_talkers(self) -> None:
        stats = TrafficStats()
        stats.update(ev(src_ip=None, dst_ip=None, protocol="Ethernet", length=60))
        assert stats.top_talkers() == []


class TestTopPorts:
    """Top ports ranked by distinct connection count."""

    def test_counts_distinct_flows_per_port(self) -> None:
        stats = TrafficStats()
        # Three distinct clients hit port 443.
        for i in range(3):
            stats.update(
                ev(src_ip=f"10.0.0.{i}", dst_ip="1.1.1.1", src_port=5000 + i, dst_port=443)
            )
        # One client hits port 80.
        stats.update(ev(src_ip="10.0.0.9", dst_ip="1.1.1.1", src_port=6000, dst_port=80))
        ports = dict(stats.top_ports())
        assert ports[443] == 3
        assert ports[80] == 1

    def test_same_flow_counted_once(self) -> None:
        stats = TrafficStats()
        # Two packets, same 5-tuple (a request + reply) -> one connection.
        stats.update(ev(src_ip="10.0.0.1", dst_ip="1.1.1.1", src_port=5000, dst_port=443))
        stats.update(ev(src_ip="1.1.1.1", dst_ip="10.0.0.1", src_port=443, dst_port=5000))
        # Port 443 saw one connection; the reply's dst_port (5000) is the same flow.
        ports = dict(stats.top_ports())
        assert ports.get(443) == 1

    def test_ordering_desc_then_port_asc(self) -> None:
        stats = TrafficStats()
        stats.update(ev(src_ip="a", dst_ip="b", src_port=1, dst_port=80))
        stats.update(ev(src_ip="c", dst_ip="b", src_port=2, dst_port=80))
        stats.update(ev(src_ip="d", dst_ip="b", src_port=3, dst_port=22))
        # 80 has 2 conns, 22 has 1 -> 80 first.
        assert stats.top_ports()[0] == (80, 2)


class TestFlows:
    """Flow creation, bidirectional aggregation, and TCP state machine."""

    def test_bidirectional_aggregation(self) -> None:
        stats = TrafficStats()
        stats.update(
            ev(src_ip="10.0.0.1", src_port=5000, dst_ip="1.1.1.1", dst_port=80, length=100)
        )
        stats.update(
            ev(src_ip="1.1.1.1", src_port=80, dst_ip="10.0.0.1", dst_port=5000, length=200)
        )
        assert stats.flow_count() == 1
        flow = stats.active_flows()[0]
        assert flow.packet_count == 2
        assert flow.byte_count == 300
        # Initiator orientation is preserved from the first packet.
        assert flow.src_ip == "10.0.0.1"
        assert flow.src_port == 5000

    def test_tcp_state_syn(self) -> None:
        stats = TrafficStats()
        stats.update(ev(tcp_flags="SYN"))
        assert stats.active_flows()[0].state == "SYN_SENT"

    def test_tcp_state_handshake_established(self) -> None:
        stats = TrafficStats()
        stats.update(ev(src_ip="A", src_port=1, dst_ip="B", dst_port=80, tcp_flags="SYN"))
        stats.update(ev(src_ip="B", src_port=80, dst_ip="A", dst_port=1, tcp_flags="SYN,ACK"))
        stats.update(ev(src_ip="A", src_port=1, dst_ip="B", dst_port=80, tcp_flags="ACK"))
        assert stats.active_flows()[0].state == "ESTABLISHED"

    def test_tcp_state_fin_closing(self) -> None:
        stats = TrafficStats()
        stats.update(ev(tcp_flags="SYN"))
        stats.update(ev(tcp_flags="FIN,ACK"))
        assert stats.active_flows()[0].state == "CLOSING"

    def test_tcp_state_final_ack_without_synack(self) -> None:
        # SYN then a bare ACK (no SYN,ACK seen) still completes the handshake.
        stats = TrafficStats()
        stats.update(ev(src_ip="A", src_port=1, dst_ip="B", dst_port=80, tcp_flags="SYN"))
        stats.update(ev(src_ip="A", src_port=1, dst_ip="B", dst_port=80, tcp_flags="ACK"))
        assert stats.active_flows()[0].state == "ESTABLISHED"

    def test_tcp_state_double_fin_closed(self) -> None:
        # A FIN from each side drives CLOSING -> CLOSED.
        stats = TrafficStats()
        stats.update(ev(src_ip="A", src_port=1, dst_ip="B", dst_port=80, tcp_flags="SYN"))
        stats.update(ev(src_ip="A", src_port=1, dst_ip="B", dst_port=80, tcp_flags="FIN,ACK"))
        stats.update(ev(src_ip="B", src_port=80, dst_ip="A", dst_port=1, tcp_flags="FIN,ACK"))
        assert stats.active_flows()[0].state == "CLOSED"

    def test_tcp_state_rst_reset(self) -> None:
        stats = TrafficStats()
        stats.update(ev(tcp_flags="SYN"))
        stats.update(ev(tcp_flags="RST"))
        assert stats.active_flows()[0].state == "RESET"

    def test_udp_flow_active(self) -> None:
        stats = TrafficStats()
        stats.update(ev(protocol="UDP", tcp_flags=None))
        assert stats.active_flows()[0].state == "ACTIVE"

    def test_icmp_flow_tracked_without_ports(self) -> None:
        stats = TrafficStats()
        stats.update(ev(protocol="ICMP", src_port=None, dst_port=None, tcp_flags=None))
        assert stats.flow_count() == 1
        assert stats.active_flows()[0].state == "ACTIVE"

    def test_non_ip_creates_no_flow(self) -> None:
        stats = TrafficStats()
        stats.update(ev(src_ip=None, dst_ip=None, protocol="ARP"))
        assert stats.flow_count() == 0

    def test_active_flows_limit_and_ordering(self) -> None:
        stats = TrafficStats()
        stats.update(ev(src_ip="A", src_port=1, dst_ip="B", dst_port=80, timestamp=10.0))
        stats.update(ev(src_ip="C", src_port=2, dst_ip="D", dst_port=80, timestamp=20.0))
        flows = stats.active_flows(limit=1)
        assert len(flows) == 1
        # Most recently seen first.
        assert flows[0].src_ip == "C"

    def test_last_seen_and_start_time(self) -> None:
        stats = TrafficStats()
        stats.update(ev(timestamp=5.0))
        stats.update(ev(timestamp=9.0))
        flow = stats.active_flows()[0]
        assert flow.start_time == 5.0
        assert flow.last_seen == 9.0


class TestFlowKey:
    """The direction-independent flow key."""

    def test_direction_independence(self) -> None:
        forward = flow_key("10.0.0.1", 5000, "1.1.1.1", 80, "TCP")
        reverse = flow_key("1.1.1.1", 80, "10.0.0.1", 5000, "TCP")
        assert forward == reverse

    def test_protocol_distinguishes(self) -> None:
        tcp = flow_key("A", 1, "B", 2, "TCP")
        udp = flow_key("A", 1, "B", 2, "UDP")
        assert tcp != udp

    def test_flow_id_matches_key(self) -> None:
        flow = Flow(
            src_ip="10.0.0.1",
            dst_ip="1.1.1.1",
            src_port=5000,
            dst_port=80,
            protocol="TCP",
            start_time=0.0,
            last_seen=0.0,
        )
        assert flow.flow_id == flow_key("10.0.0.1", 5000, "1.1.1.1", 80, "TCP")


class TestRollingWindow:
    """Rolling packet/byte-rate window driven by event timestamps."""

    def test_empty_window_zero_rate(self) -> None:
        stats = TrafficStats()
        assert stats.packets_per_second() == 0.0
        assert stats.bytes_per_second() == 0.0

    def test_all_within_window(self) -> None:
        stats = TrafficStats(window_seconds=60.0)
        # 60 packets, one per second, spanning [0, 59] -> all retained.
        for t in range(60):
            stats.update(ev(timestamp=float(t), length=100))
        assert stats.packets_per_second() == 60 / 60.0
        assert stats.bytes_per_second() == (60 * 100) / 60.0

    def test_old_entries_evicted(self) -> None:
        stats = TrafficStats(window_seconds=10.0)
        # Spread packets from t=0..20; window keeps only ts >= latest-10 = 10.
        for t in range(21):
            stats.update(ev(timestamp=float(t), length=10))
        # Retained: t in [10, 20] inclusive -> 11 packets.
        assert stats.packets_per_second() == 11 / 10.0
        assert stats.bytes_per_second() == (11 * 10) / 10.0

    def test_boundary_entry_retained(self) -> None:
        stats = TrafficStats(window_seconds=5.0)
        stats.update(ev(timestamp=0.0, length=1))
        stats.update(ev(timestamp=5.0, length=1))
        # t=0 is exactly at cutoff (5 - 5 = 0); kept because eviction is strict <.
        assert stats.packets_per_second() == 2 / 5.0


class TestSnapshot:
    """Snapshot and dict serialization."""

    def test_snapshot_fields(self) -> None:
        stats = TrafficStats()
        stats.update(ev(protocol="TCP", length=100, tcp_flags="SYN"))
        stats.update(ev(protocol="UDP", src_port=1, dst_port=53, length=50, tcp_flags=None))
        snap = stats.snapshot()
        assert snap.total_packets == 2
        assert snap.total_bytes == 150
        assert snap.protocol_packets["TCP"] == 1
        assert isinstance(snap.active_flows, list)
        assert snap.window_seconds == DEFAULT_WINDOW_SECONDS

    def test_snapshot_as_dict_roundtrips(self) -> None:
        stats = TrafficStats()
        stats.update(ev())
        d = stats.snapshot().as_dict()
        assert d["total_packets"] == 1
        assert "protocol_packets" in d
        assert "top_talkers" in d

    def test_flow_as_dict(self) -> None:
        stats = TrafficStats()
        stats.update(ev(src_ip="10.0.0.1", src_port=5000, dst_ip="1.1.1.1", dst_port=80))
        d = stats.active_flows()[0].as_dict()
        assert d["src_ip"] == "10.0.0.1"
        assert d["dst_port"] == 80
        assert d["packet_count"] == 1
        assert "flow_id" in d


class TestSummary:
    """Human-readable text summary."""

    def test_summary_contains_key_sections(self) -> None:
        stats = TrafficStats()
        stats.update(ev(protocol="TCP", length=100, tcp_flags="SYN"))
        text = stats.summary()
        assert "TRAFFIC STATISTICS" in text
        assert "Total packets" in text
        assert "Protocols" in text
        assert "Top talkers" in text
        assert "Top ports" in text
        # Multi-line output.
        assert "\n" in text


class TestBulkReconciliation:
    """A larger synthetic run to sanity-check counters reconcile exactly."""

    def test_counts_reconcile(self) -> None:
        stats = TrafficStats()
        expected_bytes = 0
        n = 1000
        for i in range(n):
            length = 40 + (i % 100)
            expected_bytes += length
            stats.update(
                ev(
                    timestamp=float(i),
                    src_ip=f"10.0.0.{i % 50}",
                    dst_ip="10.0.1.1",
                    src_port=1024 + (i % 1000),
                    dst_port=443,
                    protocol="TCP",
                    length=length,
                    tcp_flags="SYN",
                )
            )
        assert stats.total_packets == n
        assert stats.total_bytes == expected_bytes
        # Every protocol packet count sums back to the total.
        assert sum(stats.protocol_breakdown().values()) == n
        # Byte breakdown reconciles with the grand total.
        assert sum(stats.protocol_byte_breakdown().values()) == expected_bytes
