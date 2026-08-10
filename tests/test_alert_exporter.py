"""Tests for alert export functionality."""

import csv
import json
import tempfile
from pathlib import Path

import pytest

from analysis.alert_exporter import AlertExporter, export_alerts
from analysis.anomaly_detector import Alert, AlertSeverity, AlertType


def create_test_alert(  # noqa: PLR0913
    alert_id: str = "test_001",
    alert_type: AlertType = AlertType.PORT_SCAN,
    severity: AlertSeverity = AlertSeverity.HIGH,
    source_ip: str = "192.168.1.100",
    description: str = "Test alert",
    timestamp: float = 1691712345.0,
    evidence: dict | None = None,
) -> Alert:
    """Create a test alert.

    Args:
        alert_id: Alert identifier.
        alert_type: Type of alert.
        severity: Severity level.
        source_ip: Source IP address.
        description: Alert description.
        timestamp: Alert timestamp.
        evidence: Supporting evidence.

    Returns:
        Alert instance for testing.
    """
    if evidence is None:
        evidence = {"test_key": "test_value"}

    return Alert(
        alert_id=alert_id,
        timestamp=timestamp,
        type=alert_type,
        severity=severity,
        source_ip=source_ip,
        description=description,
        raw_evidence=evidence,
    )


def test_export_alerts_to_json() -> None:
    """Test exporting alerts to JSON format."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "alerts.json"
        alerts = [
            create_test_alert(alert_id="alert_1", source_ip="192.168.1.1"),
            create_test_alert(alert_id="alert_2", source_ip="192.168.1.2"),
        ]

        AlertExporter.to_json(alerts, output_path)

        assert output_path.exists()

        # Read back and verify
        with output_path.open() as f:
            data = json.load(f)

        assert len(data) == 2
        assert data[0]["alert_id"] == "alert_1"
        assert data[0]["source_ip"] == "192.168.1.1"
        assert data[1]["alert_id"] == "alert_2"


def test_export_empty_alerts_to_json() -> None:
    """Test exporting empty alert list to JSON."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "empty.json"
        alerts: list[Alert] = []

        AlertExporter.to_json(alerts, output_path)

        assert output_path.exists()

        with output_path.open() as f:
            data = json.load(f)

        assert data == []


def test_export_alerts_to_csv() -> None:
    """Test exporting alerts to CSV format."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "alerts.csv"
        alerts = [
            create_test_alert(
                alert_id="alert_1",
                alert_type=AlertType.PORT_SCAN,
                severity=AlertSeverity.HIGH,
                source_ip="192.168.1.1",
                description="Port scan detected",
            ),
            create_test_alert(
                alert_id="alert_2",
                alert_type=AlertType.TRAFFIC_SPIKE,
                severity=AlertSeverity.MEDIUM,
                source_ip="192.168.1.2",
                description="Traffic spike",
            ),
        ]

        AlertExporter.to_csv(alerts, output_path)

        assert output_path.exists()

        # Read back and verify
        with output_path.open(newline="") as f:
            reader = csv.DictReader(f)
            rows = list(reader)

        assert len(rows) == 2
        assert rows[0]["alert_id"] == "alert_1"
        assert rows[0]["type"] == "port_scan"
        assert rows[0]["severity"] == "high"
        assert rows[1]["alert_id"] == "alert_2"


def test_export_empty_alerts_to_csv() -> None:
    """Test exporting empty alert list to CSV."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "empty.csv"
        alerts: list[Alert] = []

        AlertExporter.to_csv(alerts, output_path)

        assert output_path.exists()

        # Should have header row
        with output_path.open(newline="") as f:
            reader = csv.reader(f)
            rows = list(reader)

        assert len(rows) == 1  # Header only
        assert rows[0][0] == "alert_id"


def test_export_alerts_to_markdown() -> None:
    """Test exporting alerts to Markdown format."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "alerts.md"
        alerts = [
            create_test_alert(
                alert_id="alert_1",
                alert_type=AlertType.PORT_SCAN,
                severity=AlertSeverity.HIGH,
                description="Port scan from 192.168.1.1",
            ),
            create_test_alert(
                alert_id="alert_2",
                alert_type=AlertType.TRAFFIC_SPIKE,
                severity=AlertSeverity.MEDIUM,
                description="Traffic spike detected",
            ),
        ]

        AlertExporter.to_markdown(alerts, output_path)

        assert output_path.exists()

        # Read and verify content
        content = output_path.read_text()

        assert "# Security Alert Report" in content
        assert "## Summary" in content
        assert "**Total Alerts:** 2" in content
        assert "HIGH: 1" in content
        assert "MEDIUM: 1" in content
        assert "port_scan: 1" in content
        assert "traffic_spike: 1" in content
        assert "Port scan from 192.168.1.1" in content


def test_export_empty_alerts_to_markdown() -> None:
    """Test exporting empty alert list to Markdown."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "empty.md"
        alerts: list[Alert] = []

        AlertExporter.to_markdown(alerts, output_path)

        assert output_path.exists()

        content = output_path.read_text()
        assert "No alerts detected" in content


def test_export_with_generic_method_json() -> None:
    """Test generic export method with JSON format."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "alerts.json"
        alerts = [create_test_alert()]

        AlertExporter.export(alerts, output_path, format="json")

        assert output_path.exists()
        with output_path.open() as f:
            data = json.load(f)
        assert len(data) == 1


def test_export_with_generic_method_csv() -> None:
    """Test generic export method with CSV format."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "alerts.csv"
        alerts = [create_test_alert()]

        AlertExporter.export(alerts, output_path, format="csv")

        assert output_path.exists()


def test_export_with_generic_method_markdown() -> None:
    """Test generic export method with Markdown format."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "alerts.md"
        alerts = [create_test_alert()]

        AlertExporter.export(alerts, output_path, format="markdown")

        assert output_path.exists()


def test_export_with_generic_method_md_alias() -> None:
    """Test generic export method with 'md' format alias."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "alerts.md"
        alerts = [create_test_alert()]

        AlertExporter.export(alerts, output_path, format="md")

        assert output_path.exists()


def test_export_with_unsupported_format() -> None:
    """Test that unsupported format raises ValueError."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "alerts.txt"
        alerts = [create_test_alert()]

        with pytest.raises(ValueError, match="Unsupported format"):
            AlertExporter.export(alerts, output_path, format="txt")


def test_export_creates_parent_directory() -> None:
    """Test that export creates parent directory if it doesn't exist."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "subdir" / "alerts.json"
        alerts = [create_test_alert()]

        AlertExporter.to_json(alerts, output_path)

        assert output_path.parent.exists()
        assert output_path.exists()


def test_export_with_string_path() -> None:
    """Test exporting with string path instead of Path."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = str(Path(tmpdir) / "alerts.json")
        alerts = [create_test_alert()]

        AlertExporter.to_json(alerts, output_path)

        assert Path(output_path).exists()


def test_convenience_function() -> None:
    """Test export_alerts convenience function."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "alerts.json"
        alerts = [create_test_alert()]

        export_alerts(alerts, output_path, format="json")

        assert output_path.exists()


def test_csv_evidence_serialization() -> None:
    """Test that evidence dict is properly serialized in CSV."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "alerts.csv"
        evidence = {"ports": [80, 443, 8080], "count": 15}
        alerts = [create_test_alert(evidence=evidence)]

        AlertExporter.to_csv(alerts, output_path)

        # Read back and verify evidence is JSON string
        with output_path.open(newline="") as f:
            reader = csv.DictReader(f)
            row = next(reader)

        # Parse evidence back to dict
        parsed_evidence = json.loads(row["evidence"])
        assert parsed_evidence == evidence


def test_markdown_with_multiple_severities() -> None:
    """Test Markdown export with multiple severity levels."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "alerts.md"
        alerts = [
            create_test_alert(alert_id="critical_1", severity=AlertSeverity.CRITICAL),
            create_test_alert(alert_id="high_1", severity=AlertSeverity.HIGH),
            create_test_alert(alert_id="high_2", severity=AlertSeverity.HIGH),
            create_test_alert(alert_id="medium_1", severity=AlertSeverity.MEDIUM),
            create_test_alert(alert_id="low_1", severity=AlertSeverity.LOW),
        ]

        AlertExporter.to_markdown(alerts, output_path)

        content = output_path.read_text()

        # Verify all severities are present
        assert "CRITICAL: 1" in content
        assert "HIGH: 2" in content
        assert "MEDIUM: 1" in content
        assert "LOW: 1" in content

        # Verify sections
        assert "### CRITICAL Severity" in content
        assert "### HIGH Severity" in content
        assert "### MEDIUM Severity" in content
        assert "### LOW Severity" in content


def test_markdown_with_complex_evidence() -> None:
    """Test Markdown export with complex evidence data."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "alerts.md"
        evidence = {
            "ports_contacted": [80, 443, 8080, 8443],
            "packet_count": 25,
            "time_window": 4.5,
            "success_rate": 0.15,
        }
        alerts = [create_test_alert(evidence=evidence)]

        AlertExporter.to_markdown(alerts, output_path)

        content = output_path.read_text()

        # Verify evidence is included
        assert "Evidence:" in content
        assert "ports_contacted" in content
        assert "packet_count" in content


def test_json_format_structure() -> None:
    """Test JSON export has correct structure."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "alerts.json"
        alerts = [
            create_test_alert(
                alert_id="test_123",
                timestamp=1691712345.5,
                alert_type=AlertType.PORT_SCAN,
                severity=AlertSeverity.HIGH,
                source_ip="10.0.0.1",
                description="Test description",
                evidence={"key": "value"},
            )
        ]

        AlertExporter.to_json(alerts, output_path)

        with output_path.open() as f:
            data = json.load(f)

        alert = data[0]
        assert alert["alert_id"] == "test_123"
        assert alert["timestamp"] == 1691712345.5
        assert alert["type"] == "port_scan"
        assert alert["severity"] == "high"
        assert alert["source_ip"] == "10.0.0.1"
        assert alert["description"] == "Test description"
        assert alert["raw_evidence"] == {"key": "value"}
