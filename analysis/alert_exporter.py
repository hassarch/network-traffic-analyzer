"""Alert export functionality for multiple formats.

This module provides exporters for security alerts detected by the anomaly
detection system, supporting JSON, CSV, and Markdown formats.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from analysis.anomaly_detector import Alert


class AlertExporter:
    """Export alerts to various formats (JSON, CSV, Markdown)."""

    @staticmethod
    def to_json(alerts: list[Alert], output_path: Path | str) -> None:
        """Export alerts to JSON format.

        Args:
            alerts: List of alerts to export.
            output_path: Path to output JSON file.
        """
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        alert_dicts = [alert.to_dict() for alert in alerts]

        with output_path.open("w") as f:
            json.dump(alert_dicts, f, indent=2)

    @staticmethod
    def to_csv(alerts: list[Alert], output_path: Path | str) -> None:
        """Export alerts to CSV format.

        Args:
            alerts: List of alerts to export.
            output_path: Path to output CSV file.
        """
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        if not alerts:
            # Create empty file with headers
            with output_path.open("w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(
                    [
                        "alert_id",
                        "timestamp",
                        "type",
                        "severity",
                        "source_ip",
                        "description",
                        "evidence",
                    ]
                )
            return

        with output_path.open("w", newline="") as f:
            writer = csv.writer(f)

            # Write header
            writer.writerow(
                [
                    "alert_id",
                    "timestamp",
                    "type",
                    "severity",
                    "source_ip",
                    "description",
                    "evidence",
                ]
            )

            # Write alert rows
            for alert in alerts:
                writer.writerow(
                    [
                        alert.alert_id,
                        alert.timestamp,
                        alert.type.value,
                        alert.severity.value,
                        alert.source_ip,
                        alert.description,
                        json.dumps(alert.raw_evidence),  # Serialize evidence as JSON
                    ]
                )

    @staticmethod
    def to_markdown(alerts: list[Alert], output_path: Path | str) -> None:
        """Export alerts to Markdown format (human-readable report).

        Args:
            alerts: List of alerts to export.
            output_path: Path to output Markdown file.
        """
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with output_path.open("w") as f:
            # Write header
            f.write("# Security Alert Report\n\n")

            if not alerts:
                f.write("No alerts detected.\n")
                return

            # Summary section
            f.write("## Summary\n\n")
            f.write(f"- **Total Alerts:** {len(alerts)}\n")

            # Count by severity
            severity_counts: dict[str, int] = {}
            for alert in alerts:
                severity = alert.severity.value
                severity_counts[severity] = severity_counts.get(severity, 0) + 1

            f.write("- **By Severity:**\n")
            for severity in ["critical", "high", "medium", "low"]:
                count = severity_counts.get(severity, 0)
                if count > 0:
                    f.write(f"  - {severity.upper()}: {count}\n")

            # Count by type
            type_counts: dict[str, int] = {}
            for alert in alerts:
                alert_type = alert.type.value
                type_counts[alert_type] = type_counts.get(alert_type, 0) + 1

            f.write("- **By Type:**\n")
            for alert_type, count in sorted(type_counts.items()):
                f.write(f"  - {alert_type}: {count}\n")

            f.write("\n---\n\n")

            # Detailed alerts section
            f.write("## Detailed Alerts\n\n")

            # Group alerts by severity for better organization
            for severity in ["critical", "high", "medium", "low"]:
                severity_alerts = [a for a in alerts if a.severity.value == severity]
                if not severity_alerts:
                    continue

                f.write(f"### {severity.upper()} Severity\n\n")

                for alert in severity_alerts:
                    from datetime import datetime, timezone

                    dt = datetime.fromtimestamp(alert.timestamp, tz=timezone.utc)
                    time_str = dt.strftime("%Y-%m-%d %H:%M:%S UTC")

                    f.write(f"#### {alert.type.value.replace('_', ' ').title()}\n\n")
                    f.write(f"- **Alert ID:** `{alert.alert_id}`\n")
                    f.write(f"- **Time:** {time_str}\n")
                    f.write(f"- **Source IP:** `{alert.source_ip}`\n")
                    f.write(f"- **Description:** {alert.description}\n")

                    if alert.raw_evidence:
                        f.write("- **Evidence:**\n")
                        for key, value in alert.raw_evidence.items():
                            f.write(f"  - `{key}`: {value}\n")

                    f.write("\n")

    @staticmethod
    def export(
        alerts: list[Alert],
        output_path: Path | str,
        format: str = "json",  # noqa: A002
    ) -> None:
        """Export alerts to specified format.

        Args:
            alerts: List of alerts to export.
            output_path: Path to output file.
            format: Export format ('json', 'csv', or 'markdown').

        Raises:
            ValueError: If format is not supported.
        """
        format_lower = format.lower()

        if format_lower == "json":
            AlertExporter.to_json(alerts, output_path)
        elif format_lower == "csv":
            AlertExporter.to_csv(alerts, output_path)
        elif format_lower in ("markdown", "md"):
            AlertExporter.to_markdown(alerts, output_path)
        else:
            msg = f"Unsupported format: {format}. Use 'json', 'csv', or 'markdown'."
            raise ValueError(msg)


def export_alerts(
    alerts: list[Alert],
    output_path: Path | str,
    format: str = "json",  # noqa: A002
) -> None:
    """Export alerts to file (convenience function).

    Args:
        alerts: List of alerts to export.
        output_path: Path to output file.
        format: Export format ('json', 'csv', or 'markdown').

    Raises:
        ValueError: If format is not supported.

    Example:
        >>> alerts = detector.get_recent_alerts()
        >>> export_alerts(alerts, "alerts.json", format="json")
    """
    AlertExporter.export(alerts, output_path, format=format)
