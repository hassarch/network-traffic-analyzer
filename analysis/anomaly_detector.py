"""Anomaly detection for network traffic.

This module implements various anomaly detection algorithms to identify
suspicious network activity patterns.
"""

import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from capture.parser import PacketEvent


class AlertSeverity(Enum):
    """Severity levels for alerts."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertType(Enum):
    """Types of anomaly alerts."""

    PORT_SCAN = "port_scan"
    TRAFFIC_SPIKE = "traffic_spike"
    FAILED_CONNECTION = "failed_connection"
    SUSPICIOUS_PATTERN = "suspicious_pattern"


@dataclass
class Alert:
    """Represents a security alert."""

    alert_id: str
    timestamp: float
    type: AlertType
    severity: AlertSeverity
    source_ip: str
    description: str
    raw_evidence: dict[str, any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, any]:
        """Convert alert to dictionary for serialization.

        Returns:
            Dictionary representation of the alert.
        """
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "type": self.type.value,
            "severity": self.severity.value,
            "source_ip": self.source_ip,
            "description": self.description,
            "raw_evidence": self.raw_evidence,
        }

    def __str__(self) -> str:
        """String representation for display."""
        dt = datetime.fromtimestamp(self.timestamp, tz=timezone.utc)
        time_str = dt.strftime("%Y-%m-%d %H:%M:%S")
        return (
            f"[{self.severity.value.upper()}] {time_str} | "
            f"{self.type.value} | {self.source_ip} | {self.description}"
        )


@dataclass
class PortScanWindow:
    """Tracking window for port scan detection."""

    ports_contacted: set[int] = field(default_factory=set)
    first_seen: float = 0.0
    last_seen: float = 0.0
    packet_count: int = 0


@dataclass
class ConnectionAttempt:
    """Track connection attempts for failed connection detection."""

    syn_count: int = 0
    established_count: int = 0
    reset_count: int = 0
    first_attempt: float = 0.0
    last_attempt: float = 0.0


class AnomalyDetector:
    """Detects network anomalies and generates alerts.

    Implements various detection algorithms:
    - Port scan detection (many ports from one source)
    - Traffic spike detection (rate exceeds baseline)
    - Failed connection detection (many failed TCP handshakes)
    """

    def __init__(
        self,
        port_scan_threshold: int = 15,
        port_scan_window_sec: float = 5.0,
        traffic_spike_multiplier: float = 3.0,
        failed_connection_threshold: int = 10,
        failed_connection_window_sec: float = 10.0,
    ) -> None:
        """Initialize anomaly detector.

        Args:
            port_scan_threshold: Number of distinct ports before alerting.
            port_scan_window_sec: Time window for port scan detection.
            traffic_spike_multiplier: Multiple of baseline before alerting.
            failed_connection_threshold: Number of failed attempts before alerting.
            failed_connection_window_sec: Time window for failed connection detection.
        """
        self.port_scan_threshold = port_scan_threshold
        self.port_scan_window_sec = port_scan_window_sec
        self.traffic_spike_multiplier = traffic_spike_multiplier
        self.failed_connection_threshold = failed_connection_threshold
        self.failed_connection_window_sec = failed_connection_window_sec

        # Port scan tracking: source_ip -> PortScanWindow
        self.port_scan_windows: dict[str, PortScanWindow] = defaultdict(PortScanWindow)

        # Traffic spike detection
        self.packet_counts: list[float] = []  # Timestamps of packets
        self.baseline_pps: float | None = None  # Baseline packets per second

        # Failed connection tracking: source_ip -> ConnectionAttempt
        self.connection_attempts: dict[str, ConnectionAttempt] = defaultdict(ConnectionAttempt)

        # Alert tracking
        self.alerts: list[Alert] = []
        self.alert_counter = 0

    def process_packet(self, packet: PacketEvent) -> list[Alert]:
        """Process a packet and detect anomalies.

        Args:
            packet: Parsed packet event to analyze.

        Returns:
            List of alerts generated (may be empty).
        """
        alerts = []

        # Port scan detection
        if packet.protocol == "TCP" and packet.dst_port:
            port_scan_alert = self._check_port_scan(packet)
            if port_scan_alert:
                alerts.append(port_scan_alert)

        # Traffic spike detection
        spike_alert = self._check_traffic_spike(packet)
        if spike_alert:
            alerts.append(spike_alert)

        # Failed connection detection
        if packet.protocol == "TCP" and packet.tcp_flags:
            failed_conn_alert = self._check_failed_connections(packet)
            if failed_conn_alert:
                alerts.append(failed_conn_alert)

        # Store alerts
        self.alerts.extend(alerts)

        return alerts

    def _check_port_scan(self, packet: PacketEvent) -> Alert | None:
        """Detect port scanning behavior.

        Port scan: one source IP contacts many distinct destination ports
        in a short time window.

        Args:
            packet: TCP packet to analyze.

        Returns:
            Alert if port scan detected, None otherwise.
        """
        src_ip = packet.src_ip
        dst_port = packet.dst_port

        if not dst_port:
            return None

        # Get or create tracking window
        window = self.port_scan_windows[src_ip]

        # Initialize or update window
        current_time = packet.timestamp
        if window.first_seen == 0:
            window.first_seen = current_time

        # Check if we need to reset the window (too old)
        if current_time - window.first_seen > self.port_scan_window_sec:
            # Reset window
            window.ports_contacted.clear()
            window.first_seen = current_time
            window.packet_count = 0

        # Add port to set
        window.ports_contacted.add(dst_port)
        window.last_seen = current_time
        window.packet_count += 1

        # Check threshold
        if len(window.ports_contacted) >= self.port_scan_threshold:
            # Generate alert
            port_count = len(window.ports_contacted)
            time_elapsed = current_time - window.first_seen
            alert = self._create_alert(
                alert_type=AlertType.PORT_SCAN,
                severity=AlertSeverity.HIGH,
                source_ip=src_ip,
                description=(
                    f"Port scan detected: {port_count} distinct ports "
                    f"contacted in {time_elapsed:.1f}s"
                ),
                evidence={
                    "ports_contacted": sorted(window.ports_contacted),
                    "packet_count": window.packet_count,
                    "time_window": time_elapsed,
                },
            )

            # Reset window to avoid duplicate alerts
            window.ports_contacted.clear()
            window.first_seen = current_time
            window.packet_count = 0

            return alert

        return None

    def _check_traffic_spike(self, packet: PacketEvent) -> Alert | None:
        """Detect abnormal traffic spikes.

        Uses exponential moving average (EMA) to establish baseline,
        then alerts if current rate exceeds baseline by threshold.

        Args:
            packet: Packet to analyze.

        Returns:
            Alert if traffic spike detected, None otherwise.
        """
        current_time = packet.timestamp
        self.packet_counts.append(current_time)

        # Clean old packets (keep last 60 seconds for baseline)
        cutoff = current_time - 60.0
        self.packet_counts = [t for t in self.packet_counts if t > cutoff]

        # Need at least 10 seconds of data to establish baseline
        if len(self.packet_counts) < 10:
            return None

        # Calculate current rate (packets in last second)
        one_sec_ago = current_time - 1.0
        recent_packets = sum(1 for t in self.packet_counts if t > one_sec_ago)

        # Calculate baseline (average over last 60 seconds)
        baseline = 0
        if len(self.packet_counts) > 0:
            time_span = current_time - self.packet_counts[0]
            baseline = len(self.packet_counts) / time_span if time_span > 0 else 0

        # Update baseline EMA
        if self.baseline_pps is None:
            self.baseline_pps = baseline
        else:
            # EMA with alpha = 0.1
            self.baseline_pps = 0.1 * baseline + 0.9 * self.baseline_pps

        # Check for spike
        if self.baseline_pps and recent_packets > self.baseline_pps * self.traffic_spike_multiplier:
            multiplier = recent_packets / self.baseline_pps
            return self._create_alert(
                alert_type=AlertType.TRAFFIC_SPIKE,
                severity=AlertSeverity.MEDIUM,
                source_ip="network",
                description=(
                    f"Traffic spike detected: {recent_packets:.0f} pps "
                    f"(baseline: {self.baseline_pps:.1f} pps, {multiplier:.1f}x)"
                ),
                evidence={
                    "current_pps": recent_packets,
                    "baseline_pps": self.baseline_pps,
                    "multiplier": multiplier,
                },
            )

        return None

    def _check_failed_connections(self, packet: PacketEvent) -> Alert | None:
        """Detect repeated failed connection attempts.

        Tracks SYN packets without corresponding established connections
        or with RST responses.

        Args:
            packet: TCP packet to analyze.

        Returns:
            Alert if suspicious pattern detected, None otherwise.
        """
        if not packet.tcp_flags:
            return None

        src_ip = packet.src_ip
        current_time = packet.timestamp

        # Get or create tracking entry
        attempt = self.connection_attempts[src_ip]

        # Initialize timestamp
        if attempt.first_attempt == 0:
            attempt.first_attempt = current_time

        # Check if window expired
        if current_time - attempt.first_attempt > self.failed_connection_window_sec:
            # Reset window
            attempt.syn_count = 0
            attempt.established_count = 0
            attempt.reset_count = 0
            attempt.first_attempt = current_time

        # Track connection attempts
        flags = packet.tcp_flags.split(",")
        if "SYN" in flags and "ACK" not in flags:
            # Outgoing SYN (connection attempt)
            attempt.syn_count += 1
        elif "ACK" in flags and len(flags) == 1:
            # ACK only might indicate established connection
            attempt.established_count += 1
        elif "RST" in flags:
            # Reset indicates failed/refused connection
            attempt.reset_count += 1

        attempt.last_attempt = current_time

        # Check for suspicious pattern: many SYNs with few established connections
        if attempt.syn_count >= self.failed_connection_threshold:
            success_rate = (
                attempt.established_count / attempt.syn_count if attempt.syn_count > 0 else 0
            )

            if success_rate < 0.3:  # Less than 30% success rate
                description = (
                    f"Repeated failed connections: {attempt.syn_count} attempts, "
                    f"{attempt.established_count} established, {attempt.reset_count} reset"
                )
                alert = self._create_alert(
                    alert_type=AlertType.FAILED_CONNECTION,
                    severity=AlertSeverity.MEDIUM,
                    source_ip=src_ip,
                    description=description,
                    evidence={
                        "syn_count": attempt.syn_count,
                        "established_count": attempt.established_count,
                        "reset_count": attempt.reset_count,
                        "success_rate": success_rate,
                        "time_window": current_time - attempt.first_attempt,
                    },
                )

                # Reset to avoid duplicate alerts
                attempt.syn_count = 0
                attempt.established_count = 0
                attempt.reset_count = 0
                attempt.first_attempt = current_time

                return alert

        return None

    def _create_alert(
        self,
        alert_type: AlertType,
        severity: AlertSeverity,
        source_ip: str,
        description: str,
        evidence: dict[str, any],
    ) -> Alert:
        """Create a new alert.

        Args:
            alert_type: Type of alert.
            severity: Severity level.
            source_ip: Source IP address.
            description: Human-readable description.
            evidence: Supporting evidence dictionary.

        Returns:
            New Alert instance.
        """
        self.alert_counter += 1
        alert_id = f"alert_{self.alert_counter}_{int(time.time())}"

        return Alert(
            alert_id=alert_id,
            timestamp=time.time(),
            type=alert_type,
            severity=severity,
            source_ip=source_ip,
            description=description,
            raw_evidence=evidence,
        )

    def get_recent_alerts(
        self, since: float | None = None, limit: int | None = None
    ) -> list[Alert]:
        """Get recent alerts.

        Args:
            since: Only return alerts after this timestamp.
            limit: Maximum number of alerts to return.

        Returns:
            List of alerts (newest first).
        """
        alerts = self.alerts

        if since is not None:
            alerts = [a for a in alerts if a.timestamp > since]

        # Sort by timestamp descending (newest first)
        alerts = sorted(alerts, key=lambda a: a.timestamp, reverse=True)

        if limit is not None:
            alerts = alerts[:limit]

        return alerts

    def get_alert_counts(self) -> dict[str, int]:
        """Get counts of alerts by type.

        Returns:
            Dictionary mapping alert type to count.
        """
        counts: dict[str, int] = defaultdict(int)
        for alert in self.alerts:
            counts[alert.type.value] += 1
        return dict(counts)

    def clear_old_alerts(self, max_age_seconds: float = 3600.0) -> int:
        """Clear alerts older than specified age.

        Args:
            max_age_seconds: Maximum age of alerts to keep.

        Returns:
            Number of alerts removed.
        """
        cutoff = time.time() - max_age_seconds
        original_count = len(self.alerts)
        self.alerts = [a for a in self.alerts if a.timestamp > cutoff]
        return original_count - len(self.alerts)
