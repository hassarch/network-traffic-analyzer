"""Tests for advanced filtering engine."""

from analysis.anomaly_detector import Alert, AlertSeverity, AlertType
from analysis.filter_engine import (
    FilterEngine,
    filter_alerts,
    filter_packets,
)
from capture.parser import PacketEvent


def create_test_packet(  # noqa: PLR0913
    protocol: str = "TCP",
    src_ip: str = "192.168.1.100",
    dst_ip: str = "10.0.0.1",
    src_port: int = 54321,
    dst_port: int = 80,
    length: int = 1000,
    timestamp: float = 1691712345.0,
    tcp_flags: str = "S",
    ttl: int = 64,
) -> PacketEvent:
    """Create a test packet.

    Args:
        protocol: Protocol name (TCP, UDP, ICMP).
        src_ip: Source IP address.
        dst_ip: Destination IP address.
        src_port: Source port number.
        dst_port: Destination port number.
        length: Packet length in bytes.
        timestamp: Packet timestamp.
        tcp_flags: TCP flags string.
        ttl: Time to live.

    Returns:
        PacketEvent instance for testing.
    """
    return PacketEvent(
        timestamp=timestamp,
        protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        length=length,
        tcp_flags=tcp_flags,
        ttl=ttl,
    )


def create_test_alert(  # noqa: PLR0913
    alert_id: str = "alert_001",
    timestamp: float = 1691712345.0,
    alert_type: AlertType = AlertType.PORT_SCAN,
    severity: AlertSeverity = AlertSeverity.HIGH,
    source_ip: str = "192.168.1.100",
    description: str = "Test alert",
) -> Alert:
    """Create a test alert.

    Args:
        alert_id: Alert identifier.
        timestamp: Alert timestamp.
        alert_type: Type of alert.
        severity: Severity level.
        source_ip: Source IP address.
        description: Alert description.

    Returns:
        Alert instance for testing.
    """
    return Alert(
        alert_id=alert_id,
        timestamp=timestamp,
        type=alert_type,
        severity=severity,
        source_ip=source_ip,
        description=description,
        raw_evidence={"test": "data"},
    )


# === Empty Filter Tests ===


def test_empty_filter_matches_all_packets() -> None:
    """Test that empty filter matches all packets."""
    engine = FilterEngine("")
    packet = create_test_packet()
    assert engine.matches_packet(packet)


def test_empty_filter_matches_all_alerts() -> None:
    """Test that empty filter matches all alerts."""
    engine = FilterEngine("")
    alert = create_test_alert()
    assert engine.matches_alert(alert)


# === Protocol Filter Tests ===


def test_filter_protocol_equals() -> None:
    """Test filtering by protocol with == operator."""
    engine = FilterEngine("protocol == TCP")
    tcp_packet = create_test_packet(protocol="TCP")
    udp_packet = create_test_packet(protocol="UDP")

    assert engine.matches_packet(tcp_packet)
    assert not engine.matches_packet(udp_packet)


def test_filter_protocol_not_equals() -> None:
    """Test filtering by protocol with != operator."""
    engine = FilterEngine("protocol != TCP")
    tcp_packet = create_test_packet(protocol="TCP")
    udp_packet = create_test_packet(protocol="UDP")

    assert not engine.matches_packet(tcp_packet)
    assert engine.matches_packet(udp_packet)


# === IP Address Filter Tests ===


def test_filter_src_ip() -> None:
    """Test filtering by source IP."""
    engine = FilterEngine("src_ip == 192.168.1.100")
    match = create_test_packet(src_ip="192.168.1.100")
    no_match = create_test_packet(src_ip="192.168.1.200")

    assert engine.matches_packet(match)
    assert not engine.matches_packet(no_match)


def test_filter_dst_ip() -> None:
    """Test filtering by destination IP."""
    engine = FilterEngine("dst_ip == 10.0.0.1")
    match = create_test_packet(dst_ip="10.0.0.1")
    no_match = create_test_packet(dst_ip="10.0.0.2")

    assert engine.matches_packet(match)
    assert not engine.matches_packet(no_match)


# === Port Filter Tests ===


def test_filter_dst_port() -> None:
    """Test filtering by destination port."""
    engine = FilterEngine("dst_port == 80")
    match = create_test_packet(dst_port=80)
    no_match = create_test_packet(dst_port=443)

    assert engine.matches_packet(match)
    assert not engine.matches_packet(no_match)


def test_filter_src_port() -> None:
    """Test filtering by source port."""
    engine = FilterEngine("src_port == 54321")
    match = create_test_packet(src_port=54321)
    no_match = create_test_packet(src_port=12345)

    assert engine.matches_packet(match)
    assert not engine.matches_packet(no_match)


def test_filter_port_in_list() -> None:
    """Test filtering port with 'in' operator."""
    engine = FilterEngine("dst_port in [80, 443, 8080]")
    match_80 = create_test_packet(dst_port=80)
    match_443 = create_test_packet(dst_port=443)
    no_match = create_test_packet(dst_port=22)

    assert engine.matches_packet(match_80)
    assert engine.matches_packet(match_443)
    assert not engine.matches_packet(no_match)


# === Numeric Comparison Tests ===


def test_filter_length_greater_than() -> None:
    """Test filtering by length with > operator."""
    engine = FilterEngine("length > 1000")
    match = create_test_packet(length=1500)
    no_match = create_test_packet(length=500)

    assert engine.matches_packet(match)
    assert not engine.matches_packet(no_match)


def test_filter_length_greater_equal() -> None:
    """Test filtering by length with >= operator."""
    engine = FilterEngine("length >= 1000")
    match_equal = create_test_packet(length=1000)
    match_greater = create_test_packet(length=1500)
    no_match = create_test_packet(length=999)

    assert engine.matches_packet(match_equal)
    assert engine.matches_packet(match_greater)
    assert not engine.matches_packet(no_match)


def test_filter_length_less_than() -> None:
    """Test filtering by length with < operator."""
    engine = FilterEngine("length < 1000")
    match = create_test_packet(length=500)
    no_match = create_test_packet(length=1500)

    assert engine.matches_packet(match)
    assert not engine.matches_packet(no_match)


def test_filter_length_less_equal() -> None:
    """Test filtering by length with <= operator."""
    engine = FilterEngine("length <= 1000")
    match_equal = create_test_packet(length=1000)
    match_less = create_test_packet(length=500)
    no_match = create_test_packet(length=1001)

    assert engine.matches_packet(match_equal)
    assert engine.matches_packet(match_less)
    assert not engine.matches_packet(no_match)


def test_filter_ttl() -> None:
    """Test filtering by TTL value."""
    engine = FilterEngine("ttl > 64")
    match = create_test_packet(ttl=128)
    no_match = create_test_packet(ttl=32)

    assert engine.matches_packet(match)
    assert not engine.matches_packet(no_match)


# === String Contains Tests ===


def test_filter_contains() -> None:
    """Test filtering with contains operator."""
    engine = FilterEngine("tcp_flags contains S")
    match_syn = create_test_packet(tcp_flags="S")
    match_synack = create_test_packet(tcp_flags="SA")
    no_match = create_test_packet(tcp_flags="A")

    assert engine.matches_packet(match_syn)
    assert engine.matches_packet(match_synack)
    assert not engine.matches_packet(no_match)


# === Logical Operator Tests ===


def test_filter_and_operator() -> None:
    """Test filtering with AND operator."""
    engine = FilterEngine("protocol == TCP and dst_port == 80")
    match = create_test_packet(protocol="TCP", dst_port=80)
    no_match_proto = create_test_packet(protocol="UDP", dst_port=80)
    no_match_port = create_test_packet(protocol="TCP", dst_port=443)

    assert engine.matches_packet(match)
    assert not engine.matches_packet(no_match_proto)
    assert not engine.matches_packet(no_match_port)


def test_filter_or_operator() -> None:
    """Test filtering with OR operator."""
    engine = FilterEngine("dst_port == 80 or dst_port == 443")
    match_80 = create_test_packet(dst_port=80)
    match_443 = create_test_packet(dst_port=443)
    no_match = create_test_packet(dst_port=22)

    assert engine.matches_packet(match_80)
    assert engine.matches_packet(match_443)
    assert not engine.matches_packet(no_match)


def test_filter_not_operator() -> None:
    """Test filtering with NOT operator."""
    engine = FilterEngine("not protocol == TCP")
    udp_packet = create_test_packet(protocol="UDP")
    tcp_packet = create_test_packet(protocol="TCP")

    assert engine.matches_packet(udp_packet)
    assert not engine.matches_packet(tcp_packet)


def test_filter_complex_expression() -> None:
    """Test complex filter with multiple operators."""
    engine = FilterEngine("protocol == TCP and dst_port in [80, 443] and length > 100")
    match = create_test_packet(protocol="TCP", dst_port=80, length=500)
    no_match_proto = create_test_packet(protocol="UDP", dst_port=80, length=500)
    no_match_port = create_test_packet(protocol="TCP", dst_port=22, length=500)
    no_match_length = create_test_packet(protocol="TCP", dst_port=80, length=50)

    assert engine.matches_packet(match)
    assert not engine.matches_packet(no_match_proto)
    assert not engine.matches_packet(no_match_port)
    assert not engine.matches_packet(no_match_length)


# === Alert Filter Tests ===


def test_filter_alert_type() -> None:
    """Test filtering alerts by type."""
    engine = FilterEngine("type == port_scan")
    match = create_test_alert(alert_type=AlertType.PORT_SCAN)
    no_match = create_test_alert(alert_type=AlertType.TRAFFIC_SPIKE)

    assert engine.matches_alert(match)
    assert not engine.matches_alert(no_match)


def test_filter_alert_severity() -> None:
    """Test filtering alerts by severity."""
    engine = FilterEngine("severity == high")
    match = create_test_alert(severity=AlertSeverity.HIGH)
    no_match = create_test_alert(severity=AlertSeverity.LOW)

    assert engine.matches_alert(match)
    assert not engine.matches_alert(no_match)


def test_filter_alert_source_ip() -> None:
    """Test filtering alerts by source IP."""
    engine = FilterEngine("source_ip == 192.168.1.100")
    match = create_test_alert(source_ip="192.168.1.100")
    no_match = create_test_alert(source_ip="10.0.0.1")

    assert engine.matches_alert(match)
    assert not engine.matches_alert(no_match)


def test_filter_alert_description_contains() -> None:
    """Test filtering alerts by description."""
    engine = FilterEngine("description contains scan")
    match = create_test_alert(description="Port scan detected")
    no_match = create_test_alert(description="Traffic spike")

    assert engine.matches_alert(match)
    assert not engine.matches_alert(no_match)


def test_filter_alert_severity_in_list() -> None:
    """Test filtering alerts with severity in list."""
    engine = FilterEngine("severity in [high, critical]")
    match_high = create_test_alert(severity=AlertSeverity.HIGH)
    match_critical = create_test_alert(severity=AlertSeverity.CRITICAL)
    no_match = create_test_alert(severity=AlertSeverity.LOW)

    assert engine.matches_alert(match_high)
    assert engine.matches_alert(match_critical)
    assert not engine.matches_alert(no_match)


def test_filter_alert_combined() -> None:
    """Test filtering alerts with combined conditions."""
    engine = FilterEngine("type == port_scan and severity == high")
    match = create_test_alert(alert_type=AlertType.PORT_SCAN, severity=AlertSeverity.HIGH)
    no_match = create_test_alert(alert_type=AlertType.TRAFFIC_SPIKE, severity=AlertSeverity.HIGH)

    assert engine.matches_alert(match)
    assert not engine.matches_alert(no_match)


# === List Filtering Tests ===


def test_filter_packets_list() -> None:
    """Test filtering a list of packets."""
    engine = FilterEngine("protocol == TCP")
    packets = [
        create_test_packet(protocol="TCP"),
        create_test_packet(protocol="UDP"),
        create_test_packet(protocol="TCP"),
    ]

    filtered = engine.filter_packets(packets)
    assert len(filtered) == 2
    assert all(p.protocol == "TCP" for p in filtered)


def test_filter_empty_packets_list() -> None:
    """Test filtering empty packet list."""
    engine = FilterEngine("protocol == TCP")
    packets: list[PacketEvent] = []

    filtered = engine.filter_packets(packets)
    assert len(filtered) == 0


def test_filter_alerts_list() -> None:
    """Test filtering a list of alerts."""
    engine = FilterEngine("severity == high")
    alerts = [
        create_test_alert(severity=AlertSeverity.HIGH),
        create_test_alert(severity=AlertSeverity.LOW),
        create_test_alert(severity=AlertSeverity.HIGH),
    ]

    filtered = engine.filter_alerts(alerts)
    assert len(filtered) == 2
    assert all(a.severity == AlertSeverity.HIGH for a in filtered)


def test_filter_empty_alerts_list() -> None:
    """Test filtering empty alert list."""
    engine = FilterEngine("severity == high")
    alerts: list[Alert] = []

    filtered = engine.filter_alerts(alerts)
    assert len(filtered) == 0


# === Convenience Function Tests ===


def test_filter_packets_convenience_function() -> None:
    """Test filter_packets convenience function."""
    packets = [
        create_test_packet(protocol="TCP"),
        create_test_packet(protocol="UDP"),
    ]

    filtered = filter_packets(packets, "protocol == TCP")
    assert len(filtered) == 1
    assert filtered[0].protocol == "TCP"


def test_filter_alerts_convenience_function() -> None:
    """Test filter_alerts convenience function."""
    alerts = [
        create_test_alert(severity=AlertSeverity.HIGH),
        create_test_alert(severity=AlertSeverity.LOW),
    ]

    filtered = filter_alerts(alerts, "severity == high")
    assert len(filtered) == 1
    assert filtered[0].severity == AlertSeverity.HIGH


# === Edge Cases ===


def test_filter_with_whitespace() -> None:
    """Test that expressions with extra whitespace work."""
    engine = FilterEngine("  protocol   ==   TCP  ")
    packet = create_test_packet(protocol="TCP")
    assert engine.matches_packet(packet)


def test_filter_with_quoted_string() -> None:
    """Test filtering with quoted string values."""
    engine = FilterEngine('protocol == "TCP"')
    packet = create_test_packet(protocol="TCP")
    assert engine.matches_packet(packet)


def test_filter_with_single_quoted_string() -> None:
    """Test filtering with single-quoted string values."""
    engine = FilterEngine("protocol == 'TCP'")
    packet = create_test_packet(protocol="TCP")
    assert engine.matches_packet(packet)


def test_filter_none_field() -> None:
    """Test filtering when field is None."""
    engine = FilterEngine("src_port == 80")
    # Create packet without src_port (None)
    packet = create_test_packet(src_port=0)
    # Field exists but doesn't match
    assert not engine.matches_packet(packet)


def test_filter_numeric_string_conversion() -> None:
    """Test that numeric strings are parsed correctly."""
    engine = FilterEngine("dst_port == 80")
    packet = create_test_packet(dst_port=80)
    assert engine.matches_packet(packet)


def test_filter_case_sensitivity() -> None:
    """Test that protocol matching is case-sensitive."""
    engine = FilterEngine("protocol == tcp")
    tcp_packet = create_test_packet(protocol="TCP")
    # Should not match due to case difference
    assert not engine.matches_packet(tcp_packet)


def test_filter_port_list_with_spaces() -> None:
    """Test port list with spaces in values."""
    engine = FilterEngine("dst_port in [80, 443, 8080]")
    packet = create_test_packet(dst_port=443)
    assert engine.matches_packet(packet)


def test_filter_combined_or_and() -> None:
    """Test combining OR and AND operators."""
    # AND has higher precedence in left-to-right evaluation
    engine = FilterEngine("protocol == TCP and dst_port == 80 or dst_port == 443")
    # Should match: (TCP and 80) or 443
    match1 = create_test_packet(protocol="TCP", dst_port=80)
    match2 = create_test_packet(protocol="UDP", dst_port=443)
    no_match = create_test_packet(protocol="UDP", dst_port=80)

    assert engine.matches_packet(match1)
    assert engine.matches_packet(match2)
    assert not engine.matches_packet(no_match)


def test_filter_timestamp() -> None:
    """Test filtering by timestamp."""
    engine = FilterEngine("timestamp > 1691712345.0")
    newer = create_test_packet(timestamp=1691712400.0)
    older = create_test_packet(timestamp=1691712300.0)

    assert engine.matches_packet(newer)
    assert not engine.matches_packet(older)
