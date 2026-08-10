"""Advanced filtering engine for packets and alerts.

This module provides a flexible filtering system that supports complex
boolean expressions for filtering network packets and security alerts.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from analysis.anomaly_detector import Alert
    from capture.parser import PacketEvent


@dataclass
class FilterExpression:
    """Parsed filter expression."""

    field: str
    operator: str
    value: Any


class FilterEngine:
    """Filter packets and alerts using expression syntax.

    Supports filtering by protocol, IP addresses, ports, timestamps,
    packet size, alert types, and severity levels.

    Expression Syntax:
        - Comparison: field == value, field != value
        - Numeric: field > value, field >= value, field < value, field <= value
        - Membership: field in [value1, value2, ...]
        - String matching: field contains "substring"
        - Logical: expr1 and expr2, expr1 or expr2, not expr

    Examples:
        "protocol == TCP"
        "src_ip == 192.168.1.1"
        "dst_port in [80, 443]"
        "length > 1000"
        "protocol == TCP and dst_port == 80"
    """

    def __init__(self, expression: str = "") -> None:
        """Initialize filter engine.

        Args:
            expression: Filter expression string. Empty means match all.
        """
        self.expression = expression.strip()
        self._compiled = self._compile_expression(self.expression)

    def _compile_expression(self, expr: str) -> Any:
        """Compile expression for faster evaluation.

        Args:
            expr: Expression string to compile.

        Returns:
            Compiled expression (implementation-dependent).
        """
        if not expr:
            return None
        # For now, just store the expression
        # A full implementation would parse into AST
        return expr

    def matches_packet(self, packet: PacketEvent) -> bool:
        """Check if packet matches the filter expression.

        Args:
            packet: Packet to test against filter.

        Returns:
            True if packet matches, False otherwise.
        """
        if not self.expression:
            return True  # Empty filter matches all

        # Create context with packet fields
        context = {
            "protocol": packet.protocol,
            "src_ip": packet.src_ip,
            "dst_ip": packet.dst_ip,
            "src_port": packet.src_port,
            "dst_port": packet.dst_port,
            "length": packet.length,
            "timestamp": packet.timestamp,
            "tcp_flags": packet.tcp_flags,
            "ttl": packet.ttl,
        }

        return self._evaluate_expression(self.expression, context)

    def matches_alert(self, alert: Alert) -> bool:
        """Check if alert matches the filter expression.

        Args:
            alert: Alert to test against filter.

        Returns:
            True if alert matches, False otherwise.
        """
        if not self.expression:
            return True

        # Create context with alert fields
        context = {
            "alert_id": alert.alert_id,
            "timestamp": alert.timestamp,
            "type": alert.type.value,
            "severity": alert.severity.value,
            "source_ip": alert.source_ip,
            "description": alert.description,
        }

        return self._evaluate_expression(self.expression, context)

    def _evaluate_expression(self, expr: str, context: dict[str, Any]) -> bool:
        """Evaluate expression against context.

        Args:
            expr: Expression to evaluate.
            context: Dictionary of field values.

        Returns:
            Boolean result of evaluation.
        """
        expr = expr.strip()

        # Handle logical operators (simple left-to-right evaluation)
        if " or " in expr:
            parts = expr.split(" or ", 1)
            return self._evaluate_expression(parts[0], context) or self._evaluate_expression(
                parts[1], context
            )

        if " and " in expr:
            parts = expr.split(" and ", 1)
            return self._evaluate_expression(parts[0], context) and self._evaluate_expression(
                parts[1], context
            )

        if expr.startswith("not "):
            return not self._evaluate_expression(expr[4:], context)

        # Handle comparison operators
        return self._evaluate_comparison(expr, context)

    def _evaluate_comparison(  # noqa: PLR0911, PLR0912
        self, expr: str, context: dict[str, Any]
    ) -> bool:
        """Evaluate comparison expression.

        Args:
            expr: Comparison expression.
            context: Field values.

        Returns:
            Boolean result.
        """
        # Try different operators in order of specificity
        for op in ["==", "!=", ">=", "<=", ">", "<", " in ", " contains "]:
            if op in expr:
                parts = expr.split(op, 1)
                if len(parts) == 2:
                    field = parts[0].strip()
                    value_str = parts[1].strip()

                    field_value = context.get(field)

                    # Handle 'in' operator
                    if op == " in ":
                        # Parse list: [value1, value2, ...]
                        value_str = value_str.strip("[]")
                        values = [v.strip().strip("\"'") for v in value_str.split(",")]
                        # Try numeric conversion
                        try:  # noqa: SIM105
                            values = [int(v) for v in values]
                        except ValueError:
                            pass  # Keep as strings
                        return field_value in values

                    # Handle 'contains' operator
                    if op == " contains ":
                        search_str = value_str.strip("\"'")
                        if field_value is None:
                            return False
                        return search_str in str(field_value)

                    # Parse value
                    value = self._parse_value(value_str)

                    # Handle None values
                    if field_value is None:
                        return op == "!=" if value is not None else op == "=="

                    # Perform comparison
                    if op == "==":
                        return field_value == value
                    if op == "!=":
                        return field_value != value
                    if op == ">":
                        return field_value > value
                    if op == ">=":
                        return field_value >= value
                    if op == "<":
                        return field_value < value
                    if op == "<=":
                        return field_value <= value

        # If no operator found, treat as boolean field
        return bool(context.get(expr.strip()))

    def _parse_value(self, value_str: str) -> Any:  # noqa: PLR0911
        """Parse value from string.

        Args:
            value_str: String representation of value.

        Returns:
            Parsed value (int, float, str, or None).
        """
        value_str = value_str.strip()

        # Remove quotes for strings
        if value_str.startswith('"') and value_str.endswith('"'):
            return value_str[1:-1]
        if value_str.startswith("'") and value_str.endswith("'"):
            return value_str[1:-1]

        # Try numeric conversion
        try:
            if "." in value_str:
                return float(value_str)
            return int(value_str)
        except ValueError:
            pass

        # Special values
        if value_str.lower() == "none":
            return None
        if value_str.lower() == "true":
            return True
        if value_str.lower() == "false":
            return False

        # Return as string
        return value_str

    def filter_packets(self, packets: list[PacketEvent]) -> list[PacketEvent]:
        """Filter list of packets.

        Args:
            packets: List of packets to filter.

        Returns:
            Filtered list of packets.
        """
        return [p for p in packets if self.matches_packet(p)]

    def filter_alerts(self, alerts: list[Alert]) -> list[Alert]:
        """Filter list of alerts.

        Args:
            alerts: List of alerts to filter.

        Returns:
            Filtered list of alerts.
        """
        return [a for a in alerts if self.matches_alert(a)]


def filter_packets(packets: list[PacketEvent], expression: str) -> list[PacketEvent]:
    """Filter packets using expression (convenience function).

    Args:
        packets: List of packets to filter.
        expression: Filter expression string.

    Returns:
        Filtered list of packets.

    Example:
        >>> filtered = filter_packets(packets, "protocol == TCP and dst_port == 80")
    """
    engine = FilterEngine(expression)
    return engine.filter_packets(packets)


def filter_alerts(alerts: list[Alert], expression: str) -> list[Alert]:
    """Filter alerts using expression (convenience function).

    Args:
        alerts: List of alerts to filter.
        expression: Filter expression string.

    Returns:
        Filtered list of alerts.

    Example:
        >>> filtered = filter_alerts(alerts, "severity == high")
    """
    engine = FilterEngine(expression)
    return engine.filter_alerts(alerts)
