"""Unit tests for the terminal dashboard (:mod:`dashboard.terminal_ui`).

Rendering is pure: each ``build_*`` helper and :func:`render_dashboard` turns a
:class:`~analysis.stats.StatsSnapshot` into a `rich` renderable with no side
effects. Tests render to a recording :class:`rich.console.Console` and assert on
the exported text, so no live traffic or terminal is required. The live-driving
:class:`TerminalDashboard` is exercised with a stub provider and an inline
(non-screen) console.
"""

from __future__ import annotations

import pytest

from analysis.stats import DEFAULT_WINDOW_SECONDS, StatsSnapshot

rich = pytest.importorskip("rich", reason="terminal dashboard requires the 'rich' extra")

from rich.console import Console  # noqa: E402 - imported after importorskip guard

from dashboard import terminal_ui  # noqa: E402
from dashboard.terminal_ui import (  # noqa: E402
    TerminalDashboard,
    build_flows_table,
    build_ports_table,
    build_protocol_table,
    build_summary_panel,
    build_talkers_table,
    format_bytes,
    format_duration,
    render_dashboard,
)


def snap(  # noqa: PLR0913 - keyword-only snapshot builder mirroring StatsSnapshot
    *,
    total_packets: int = 3,
    total_bytes: int = 3000,
    protocol_packets: dict[str, int] | None = None,
    protocol_bytes: dict[str, int] | None = None,
    top_talkers: list[tuple[str, int]] | None = None,
    top_ports: list[tuple[int, int]] | None = None,
    active_flows: list[dict[str, object]] | None = None,
    packets_per_second: float = 1.5,
    bytes_per_second: float = 1500.0,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
) -> StatsSnapshot:
    """Build a StatsSnapshot with representative defaults for terse setup."""
    return StatsSnapshot(
        total_packets=total_packets,
        total_bytes=total_bytes,
        protocol_packets=protocol_packets or {"TCP": 2, "UDP": 1},
        protocol_bytes=protocol_bytes or {"TCP": 2000, "UDP": 1000},
        top_talkers=top_talkers or [("10.0.0.1", 2000), ("10.0.0.2", 1000)],
        top_ports=top_ports or [(443, 2), (53, 1)],
        active_flows=active_flows
        or [
            {
                "src_ip": "10.0.0.1",
                "dst_ip": "1.1.1.1",
                "src_port": 5000,
                "dst_port": 443,
                "protocol": "TCP",
                "state": "ESTABLISHED",
                "packet_count": 2,
                "byte_count": 2000,
            }
        ],
        packets_per_second=packets_per_second,
        bytes_per_second=bytes_per_second,
        window_seconds=window_seconds,
    )


def render_text(renderable: object, *, width: int = 100, height: int = 40) -> str:
    """Render any rich renderable to plain text via a recording console."""
    console = Console(record=True, width=width, height=height, file=None)
    console.print(renderable)
    return console.export_text()


class TestFormatHelpers:
    """Byte and duration formatting."""

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (0, "0 B"),
            (512, "512 B"),
            (1024, "1.0 KB"),
            (1536, "1.5 KB"),
            (1024 * 1024, "1.0 MB"),
            (1024 * 1024 * 1024, "1.0 GB"),
        ],
    )
    def test_format_bytes(self, value: int, expected: str) -> None:
        assert format_bytes(value) == expected

    @pytest.mark.parametrize(
        ("seconds", "expected"),
        [
            (0, "00:00"),
            (5, "00:05"),
            (65, "01:05"),
            (3661, "1:01:01"),
        ],
    )
    def test_format_duration(self, seconds: int, expected: str) -> None:
        assert format_duration(seconds) == expected


class TestSummaryPanel:
    """Header panel shows totals, rate, flow count and (optional) elapsed."""

    def test_shows_totals_and_rate(self) -> None:
        text = render_text(build_summary_panel(snap()))
        assert "Network Traffic Analyzer" in text
        assert "Packets" in text
        assert "pkt/s" in text

    def test_elapsed_shown_when_provided(self) -> None:
        text = render_text(build_summary_panel(snap(), elapsed_seconds=65))
        assert "Elapsed" in text
        assert "01:05" in text

    def test_elapsed_absent_when_none(self) -> None:
        text = render_text(build_summary_panel(snap(), elapsed_seconds=None))
        assert "Elapsed" not in text


class TestTables:
    """Each table renders its rows and key values."""

    def test_protocol_table(self) -> None:
        text = render_text(build_protocol_table(snap()))
        assert "Protocols" in text
        assert "TCP" in text
        assert "UDP" in text

    def test_talkers_table(self) -> None:
        text = render_text(build_talkers_table(snap()))
        assert "Top Talkers" in text
        assert "10.0.0.1" in text

    def test_ports_table_maps_well_known_service(self) -> None:
        text = render_text(build_ports_table(snap()))
        assert "Top Ports" in text
        assert "443" in text
        # 443 maps to a friendly service label.
        assert "https" in text

    def test_flows_table(self) -> None:
        text = render_text(build_flows_table(snap()))
        assert "Active Connections" in text
        assert "10.0.0.1:5000" in text
        assert "1.1.1.1:443" in text
        assert "ESTABLISHED" in text

    def test_flows_table_handles_portless_flow(self) -> None:
        s = snap(
            active_flows=[
                {
                    "src_ip": "10.0.0.1",
                    "dst_ip": "8.8.8.8",
                    "src_port": None,
                    "dst_port": None,
                    "protocol": "ICMP",
                    "state": "ACTIVE",
                    "packet_count": 1,
                    "byte_count": 98,
                }
            ]
        )
        text = render_text(build_flows_table(s))
        assert "ICMP" in text
        # No trailing ":None" for a portless endpoint.
        assert ":None" not in text


class TestRenderDashboard:
    """The composed full-screen layout."""

    def test_contains_all_sections(self) -> None:
        text = render_text(render_dashboard(snap(), elapsed_seconds=10), width=120, height=45)
        for section in (
            "Network Traffic Analyzer",
            "Protocols",
            "Top Talkers",
            "Top Ports",
            "Active Connections",
        ):
            assert section in text

    def test_empty_snapshot_renders(self) -> None:
        empty = snap(
            total_packets=0,
            total_bytes=0,
            protocol_packets={},
            protocol_bytes={},
            top_talkers=[],
            top_ports=[],
            active_flows=[],
            packets_per_second=0.0,
            bytes_per_second=0.0,
        )
        # Must not raise (division-by-zero guard on the percentage column).
        text = render_text(render_dashboard(empty), width=120, height=45)
        assert "Network Traffic Analyzer" in text


class TestTerminalDashboard:
    """Live-driving loop with a stub provider."""

    def test_requires_rich(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(terminal_ui, "RICH_AVAILABLE", False)
        with pytest.raises(RuntimeError, match="rich"):
            TerminalDashboard(snap)

    def test_runs_until_should_continue_false(self) -> None:
        calls = {"n": 0}

        def provider() -> StatsSnapshot:
            calls["n"] += 1
            return snap()

        # Continue for two frames, then stop.
        remaining = {"n": 2}

        def should_continue() -> bool:
            if remaining["n"] <= 0:
                return False
            remaining["n"] -= 1
            return True

        console = Console(record=True, width=100, height=40)
        dash = TerminalDashboard(provider, refresh_per_second=0.0, console=console)
        frames = dash.run(should_continue, screen=False, start_time=0.0)

        # Two looped frames plus the always-drawn final frame.
        assert frames == 3
        assert calls["n"] == 3

    def test_max_frames_caps_loop(self) -> None:
        dash = TerminalDashboard(
            snap,
            refresh_per_second=0.0,
            console=Console(record=True, width=100, height=40),
        )
        # should_continue always true, but max_frames bounds the loop.
        frames = dash.run(lambda: True, screen=False, start_time=0.0, max_frames=3)
        # 3 looped frames + 1 final frame.
        assert frames == 4

    def test_positive_refresh_rate_sleeps_between_frames(self) -> None:
        # A positive refresh rate exercises the inter-frame sleep path; a high
        # rate keeps the interval tiny so the test stays fast.
        dash = TerminalDashboard(
            snap,
            refresh_per_second=1000.0,
            console=Console(record=True, width=100, height=40),
        )
        frames = dash.run(lambda: True, screen=False, start_time=0.0, max_frames=1)
        # 1 looped frame (with a sleep) + 1 final frame.
        assert frames == 2
