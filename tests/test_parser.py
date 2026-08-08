"""Unit tests for the protocol parser (:mod:`capture.parser`).

Packets are built with Scapy and round-tripped through raw bytes
(``Ether(bytes(pkt))``) so they are dissected exactly as they would be when
read from a live capture or a ``.pcap`` file. This avoids Scapy's lazy
address-resolution machinery (which would try to touch the network) and mirrors
production behavior faithfully.
"""

from __future__ import annotations

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw

from capture.parser import (
    PacketEvent,
    format_tcp_flags,
    parse_many,
    parse_packet,
)

# A stable destination MAC so Ethernet serialization never triggers ARP/ND.
DST_MAC = "aa:bb:cc:dd:ee:ff"


def wire(pkt: Packet) -> Packet:
    """Serialize then re-dissect a packet, as if it came off the wire."""
    return Ether(bytes(pkt))


class TestFormatTcpFlags:
    """Tests for :func:`format_tcp_flags`."""

    def test_no_flags(self) -> None:
        assert format_tcp_flags(0) == ""

    def test_single_flag(self) -> None:
        assert format_tcp_flags(0x02) == "SYN"

    def test_syn_ack_canonical_order(self) -> None:
        # 0x12 = SYN | ACK; order must be stable regardless of input.
        assert format_tcp_flags(0x12) == "SYN,ACK"

    def test_multiple_flags_order(self) -> None:
        assert format_tcp_flags(0x01 | 0x08 | 0x20) == "FIN,PSH,URG"

    def test_all_flags(self) -> None:
        assert format_tcp_flags(0xFF) == "FIN,SYN,RST,PSH,ACK,URG,ECE,CWR"


class TestIPv4Transport:
    """Tests for IPv4 + TCP/UDP/ICMP parsing."""

    def test_tcp_syn(self) -> None:
        pkt = wire(
            Ether(dst=DST_MAC)
            / IP(src="10.0.0.1", dst="10.0.0.2", ttl=64)
            / TCP(sport=5000, dport=443, flags="S")
        )
        ev = parse_packet(pkt, interface="eth0")
        assert ev is not None
        assert ev.protocol == "TCP"
        assert ev.src_ip == "10.0.0.1"
        assert ev.dst_ip == "10.0.0.2"
        assert ev.src_port == 5000
        assert ev.dst_port == 443
        assert ev.tcp_flags == "SYN"
        assert ev.ttl == 64
        assert ev.interface == "eth0"

    def test_tcp_flag_combination(self) -> None:
        pkt = wire(Ether(dst=DST_MAC) / IP() / TCP(flags="SA"))
        ev = parse_packet(pkt)
        assert ev is not None
        assert ev.tcp_flags == "SYN,ACK"

    def test_udp(self) -> None:
        pkt = wire(
            Ether(dst=DST_MAC) / IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=1111, dport=9999)
        )
        ev = parse_packet(pkt)
        assert ev is not None
        assert ev.protocol == "UDP"
        assert ev.src_port == 1111
        assert ev.dst_port == 9999
        assert ev.tcp_flags is None

    def test_icmp(self) -> None:
        pkt = wire(Ether(dst=DST_MAC) / IP(ttl=50) / ICMP())
        ev = parse_packet(pkt)
        assert ev is not None
        assert ev.protocol == "ICMP"
        assert ev.src_port is None
        assert ev.dst_port is None
        assert ev.ttl == 50


class TestIPv6:
    """Tests for IPv6 parsing (hop limit maps to ttl)."""

    def test_ipv6_tcp(self) -> None:
        pkt = wire(
            Ether(dst=DST_MAC) / IPv6(src="::1", dst="fe80::2", hlim=42) / TCP(sport=2, dport=80)
        )
        ev = parse_packet(pkt)
        assert ev is not None
        assert ev.protocol == "TCP"
        assert ev.src_ip == "::1"
        assert ev.dst_ip == "fe80::2"
        assert ev.ttl == 42  # IPv6 hop limit recorded as ttl
        assert ev.dst_port == 80

    def test_ipv6_udp(self) -> None:
        pkt = wire(Ether(dst=DST_MAC) / IPv6(src="::1", dst="::2") / UDP(sport=5, dport=6))
        ev = parse_packet(pkt)
        assert ev is not None
        assert ev.protocol == "UDP"
        assert ev.src_ip == "::1"


class TestDNS:
    """Tests for DNS query/response parsing."""

    def test_dns_query(self) -> None:
        pkt = wire(
            Ether(dst=DST_MAC)
            / IP()
            / UDP(sport=5353, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="example.com"))
        )
        ev = parse_packet(pkt)
        assert ev is not None
        assert ev.protocol == "DNS"
        assert ev.dns_qname == "example.com"  # trailing dot stripped
        assert ev.dns_qr is False

    def test_dns_response(self) -> None:
        pkt = wire(
            Ether(dst=DST_MAC)
            / IP()
            / UDP(sport=53, dport=5353)
            / DNS(
                qr=1,
                qd=DNSQR(qname="example.com"),
                an=DNSRR(rrname="example.com", rdata="1.2.3.4"),
            )
        )
        ev = parse_packet(pkt)
        assert ev is not None
        assert ev.protocol == "DNS"
        assert ev.dns_qr is True
        assert ev.dns_qname == "example.com"


class TestHTTP:
    """Tests for opportunistic plaintext HTTP parsing."""

    def test_http_get(self) -> None:
        payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
        pkt = wire(
            Ether(dst=DST_MAC) / IP() / TCP(sport=40000, dport=80, flags="PA") / Raw(load=payload)
        )
        ev = parse_packet(pkt)
        assert ev is not None
        assert ev.protocol == "HTTP"
        assert ev.http_method == "GET"
        assert ev.http_host == "example.com"
        assert ev.tcp_flags == "PSH,ACK"  # transport details still captured

    def test_http_post_on_8080(self) -> None:
        payload = b"POST /submit HTTP/1.1\r\nHost: api.local\r\n\r\n"
        pkt = wire(Ether(dst=DST_MAC) / IP() / TCP(sport=5, dport=8080) / Raw(load=payload))
        ev = parse_packet(pkt)
        assert ev is not None
        assert ev.protocol == "HTTP"
        assert ev.http_method == "POST"
        assert ev.http_host == "api.local"

    def test_non_http_tcp_payload_on_http_port_is_plain_tcp(self) -> None:
        # Binary junk on port 80 must not be misclassified as HTTP.
        pkt = wire(
            Ether(dst=DST_MAC) / IP() / TCP(sport=1, dport=80) / Raw(load=b"\x00\x01\x02not-http")
        )
        ev = parse_packet(pkt)
        assert ev is not None
        assert ev.protocol == "TCP"
        assert ev.http_method is None

    def test_http_like_payload_on_non_http_port_ignored(self) -> None:
        payload = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        pkt = wire(Ether(dst=DST_MAC) / IP() / TCP(sport=1, dport=12345) / Raw(load=payload))
        ev = parse_packet(pkt)
        assert ev is not None
        assert ev.protocol == "TCP"
        assert ev.http_method is None


class TestARPAndEthernet:
    """Tests for non-IP link-layer packets."""

    def test_arp(self) -> None:
        pkt = wire(Ether(dst=DST_MAC) / ARP(psrc="10.0.0.1", pdst="10.0.0.2"))
        ev = parse_packet(pkt)
        assert ev is not None
        assert ev.protocol == "ARP"
        assert ev.src_ip == "10.0.0.1"
        assert ev.dst_ip == "10.0.0.2"
        assert ev.src_port is None
        assert ev.ttl is None

    def test_bare_ethernet(self) -> None:
        pkt = Ether(dst=DST_MAC, src="11:22:33:44:55:66", type=0x9999)
        ev = parse_packet(wire(pkt))
        assert ev is not None
        assert ev.protocol in {"Ethernet", "OTHER"}
        assert ev.src_ip is None


class TestMalformed:
    """Tests that malformed/truncated packets are skipped, not fatal."""

    def test_truncated_does_not_raise(self) -> None:
        full = bytes(Ether(dst=DST_MAC) / IP() / TCP())
        truncated = Ether(full[:20])
        # Must not raise; may return an event or None, but never crash.
        result = parse_packet(truncated)
        assert result is None or isinstance(result, PacketEvent)

    def test_empty_payload_raw_on_http_port(self) -> None:
        pkt = wire(Ether(dst=DST_MAC) / IP() / TCP(dport=80) / Raw(load=b""))
        ev = parse_packet(pkt)
        assert ev is not None
        assert ev.protocol == "TCP"


class TestMetadata:
    """Tests for timestamp/length/interface handling."""

    def test_timestamp_override(self) -> None:
        pkt = wire(Ether(dst=DST_MAC) / IP() / UDP())
        ev = parse_packet(pkt, timestamp=1234.5)
        assert ev is not None
        assert ev.timestamp == 1234.5

    def test_length_matches_frame(self) -> None:
        pkt = wire(Ether(dst=DST_MAC) / IP() / UDP() / Raw(load=b"hello"))
        ev = parse_packet(pkt)
        assert ev is not None
        assert ev.length == len(pkt)

    def test_as_dict_roundtrips_fields(self) -> None:
        pkt = wire(Ether(dst=DST_MAC) / IP(src="1.1.1.1") / TCP(dport=443, flags="S"))
        ev = parse_packet(pkt)
        assert ev is not None
        d = ev.as_dict()
        assert d["src_ip"] == "1.1.1.1"
        assert d["dst_port"] == 443
        assert d["tcp_flags"] == "SYN"

    def test_summary_is_one_line(self) -> None:
        pkt = wire(
            Ether(dst=DST_MAC) / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(dport=443, flags="S")
        )
        ev = parse_packet(pkt)
        assert ev is not None
        summary = ev.summary()
        assert "\n" not in summary
        assert "TCP" in summary


class TestParseMany:
    """Tests for the batch :func:`parse_many` helper."""

    def test_parses_mixed_batch(self) -> None:
        packets = [
            wire(Ether(dst=DST_MAC) / IP() / TCP(dport=443, flags="S")),
            wire(Ether(dst=DST_MAC) / IP() / UDP(dport=53) / DNS(qd=DNSQR(qname="a.com"))),
            wire(Ether(dst=DST_MAC) / IP() / ICMP()),
        ]
        events = parse_many(packets, interface="eth0")
        assert len(events) == 3
        assert {e.protocol for e in events} == {"TCP", "DNS", "ICMP"}
        assert all(e.interface == "eth0" for e in events)


class TestBulkClassification:
    """Bulk accuracy check toward the PRD's >=99% classification criterion."""

    def _build_corpus(self) -> list[tuple[Packet, str]]:
        """Build a large, varied corpus of (packet, expected_protocol) pairs."""
        corpus: list[tuple[Packet, str]] = []
        for i in range(250):
            corpus.append(
                (
                    wire(
                        Ether(dst=DST_MAC)
                        / IP(src=f"10.0.0.{i % 254}", dst="10.0.1.1", ttl=64)
                        / TCP(sport=1024 + i, dport=443, flags="S")
                    ),
                    "TCP",
                )
            )
        for i in range(250):
            corpus.append(
                (
                    wire(
                        Ether(dst=DST_MAC)
                        / IP(src=f"10.0.2.{i % 254}", dst="10.0.3.1")
                        / UDP(sport=2048 + i, dport=1900)
                    ),
                    "UDP",
                )
            )
        for i in range(250):
            corpus.append(
                (
                    wire(
                        Ether(dst=DST_MAC)
                        / IP()
                        / UDP(sport=3000 + i, dport=53)
                        / DNS(rd=1, qd=DNSQR(qname=f"host{i}.example.com"))
                    ),
                    "DNS",
                )
            )
        for _ in range(250):
            corpus.append((wire(Ether(dst=DST_MAC) / IP() / ICMP()), "ICMP"))
        return corpus

    def test_classifies_at_least_99_percent(self) -> None:
        corpus = self._build_corpus()
        assert len(corpus) >= 1000
        correct = 0
        for pkt, expected in corpus:
            ev = parse_packet(pkt)
            if ev is not None and ev.protocol == expected:
                correct += 1
        accuracy = correct / len(corpus)
        assert accuracy >= 0.99, f"classification accuracy {accuracy:.3%} < 99%"

    def test_endpoints_extracted_for_all_ip_packets(self) -> None:
        corpus = self._build_corpus()
        with_endpoints = 0
        for pkt, _ in corpus:
            ev = parse_packet(pkt)
            if ev is not None and ev.src_ip is not None and ev.dst_ip is not None:
                with_endpoints += 1
        assert with_endpoints / len(corpus) >= 0.99


@pytest.mark.parametrize(
    ("flags_str", "expected"),
    [
        ("S", "SYN"),
        ("SA", "SYN,ACK"),
        ("FA", "FIN,ACK"),
        ("PA", "PSH,ACK"),
        ("R", "RST"),
    ],
)
def test_tcp_flag_strings(flags_str: str, expected: str) -> None:
    """Parametrized round-trip of common TCP flag combinations."""
    pkt = wire(Ether(dst=DST_MAC) / IP() / TCP(flags=flags_str))
    ev = parse_packet(pkt)
    assert ev is not None
    assert ev.tcp_flags == expected
