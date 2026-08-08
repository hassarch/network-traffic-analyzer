"""Real-time terminal dashboard for the Network Traffic Analyzer.

This module renders a live, full-screen terminal view of the traffic statistics
produced by :class:`analysis.stats.TrafficStats`. It is built on `rich` (an
optional dependency, part of the ``terminal`` extra) and is split into two
layers:

* **Pure rendering** — :func:`render_dashboard` and the ``build_*`` helpers turn
  an immutable :class:`~analysis.stats.StatsSnapshot` into `rich` renderables.
  They have no side effects and no timing, so they are unit-tested by rendering
  to a recording :class:`rich.console.Console` and asserting on the text.

* **Live driving** — :class:`TerminalDashboard` polls a *snapshot provider*
  callable on a fixed cadence and repaints a :class:`rich.live.Live` display
  until a ``should_continue()`` predicate returns ``False``. The provider is
  expected to read a consistent snapshot (under a lock, when a capture thread is
  writing concurrently), keeping this module free of any locking policy itself.

If `rich` is not installed, :data:`RICH_AVAILABLE` is ``False`` and constructing
a :class:`TerminalDashboard` raises a clear error; the pure builders are simply
unavailable. Callers should check :data:`RICH_AVAILABLE` and degrade gracefully.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

try:
    from rich.console import Console
    from rich.layout import Layout
    from rich.live import Live
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    RICH_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only when the extra is absent
    RICH_AVAILABLE = False

if TYPE_CHECKING:
    from collections.abc import Callable

    from analysis.stats import StatsSnapshot

# How many rows of each ranked table to show so the layout stays screen-friendly.
_MAX_TALKERS = 8
_MAX_PORTS = 8
_MAX_FLOWS = 12

# A small, well-known port -> service map for friendlier top-ports output.
_WELL_KNOWN_PORTS = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    80: "http",
    110: "pop3",
    123: "ntp",
    143: "imap",
    161: "snmp",
    443: "https",
    445: "smb",
    465: "smtps",
    587: "submission",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    3389: "rdp",
    5432: "postgres",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
}

# Per-state colors for the connections table.
_STATE_STYLES = {
    "NEW": "dim",
    "SYN_SENT": "yellow",
    "ESTABLISHED": "green",
    "CLOSING": "cyan",
    "CLOSED": "dim",
    "RESET": "red",
    "ACTIVE": "blue",
}


def format_bytes(num_bytes: float) -> str:
    """Render a byte count in human-readable units (B/KB/MB/...).

    Bytes are shown as a whole number; larger units get one decimal place.

    Args:
        num_bytes: Number of bytes (non-negative).

    Returns:
        A short string such as ``"512 B"``, ``"1.5 KB"`` or ``"2.0 MB"``.
    """
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{int(value)} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    # Unreachable (the loop always returns), but keeps type checkers satisfied.
    return f"{value:.1f} PB"  # pragma: no cover


def format_duration(seconds: float) -> str:
    """Format an elapsed duration as ``H:MM:SS`` (or ``MM:SS`` under an hour)."""
    total = int(seconds)
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def _endpoint(ip: object, port: object) -> str:
    """Format an ``ip:port`` endpoint, tolerating missing ports."""
    if port is None or port == -1:
        return str(ip)
    return f"{ip}:{port}"


def build_summary_panel(
    snapshot: StatsSnapshot,
    *,
    elapsed_seconds: float | None = None,
) -> Panel:
    """Build the header panel: totals, live rate, flow count and elapsed time."""
    rate = Text()
    rate.append("Packets ", style="bold")
    rate.append(f"{snapshot.total_packets:,}", style="bold cyan")
    rate.append("   Bytes ", style="bold")
    rate.append(format_bytes(snapshot.total_bytes), style="bold cyan")
    rate.append("   Rate ", style="bold")
    rate.append(
        f"{snapshot.packets_per_second:.1f} pkt/s",
        style="bold green",
    )
    rate.append(" / ", style="dim")
    rate.append(f"{format_bytes(snapshot.bytes_per_second)}/s", style="bold green")
    rate.append("   Flows ", style="bold")
    rate.append(f"{len(snapshot.active_flows):,}", style="bold magenta")
    if elapsed_seconds is not None:
        rate.append("   Elapsed ", style="bold")
        rate.append(format_duration(elapsed_seconds), style="bold")

    return Panel(
        rate,
        title="[bold]Network Traffic Analyzer[/bold]",
        subtitle=f"[dim]rolling window: {snapshot.window_seconds:g}s[/dim]",
        border_style="bright_blue",
    )


def build_protocol_table(snapshot: StatsSnapshot) -> Panel:
    """Build the per-protocol packet/byte breakdown table."""
    table = Table(expand=True, box=None, pad_edge=False)
    table.add_column("Protocol", style="cyan", no_wrap=True)
    table.add_column("Packets", justify="right")
    table.add_column("Bytes", justify="right")
    table.add_column("%", justify="right", style="dim")

    total = snapshot.total_packets or 1
    for proto, count in snapshot.protocol_packets.items():
        byte_count = snapshot.protocol_bytes.get(proto, 0)
        pct = 100.0 * count / total
        table.add_row(proto, f"{count:,}", format_bytes(byte_count), f"{pct:.0f}%")

    return Panel(table, title="Protocols", border_style="blue")


def build_talkers_table(snapshot: StatsSnapshot) -> Panel:
    """Build the top-talkers table (IPs ranked by bytes)."""
    table = Table(expand=True, box=None, pad_edge=False)
    table.add_column("Host", style="green", no_wrap=True)
    table.add_column("Bytes", justify="right")

    for ip, byte_count in snapshot.top_talkers[:_MAX_TALKERS]:
        table.add_row(str(ip), format_bytes(byte_count))

    return Panel(table, title="Top Talkers", border_style="green")


def build_ports_table(snapshot: StatsSnapshot) -> Panel:
    """Build the top-ports table (ports ranked by distinct connections)."""
    table = Table(expand=True, box=None, pad_edge=False)
    table.add_column("Port", justify="right", style="yellow", no_wrap=True)
    table.add_column("Service", style="dim")
    table.add_column("Conns", justify="right")

    for port, conns in snapshot.top_ports[:_MAX_PORTS]:
        service = _WELL_KNOWN_PORTS.get(port, "")
        table.add_row(str(port), service, f"{conns:,}")

    return Panel(table, title="Top Ports", border_style="yellow")


def build_flows_table(snapshot: StatsSnapshot) -> Panel:
    """Build the active-connections table from the snapshot's flow dicts."""
    table = Table(expand=True, box=None, pad_edge=False)
    table.add_column("Source", style="cyan", no_wrap=True)
    table.add_column("Destination", style="cyan", no_wrap=True)
    table.add_column("Proto", no_wrap=True)
    table.add_column("State", no_wrap=True)
    table.add_column("Pkts", justify="right")
    table.add_column("Bytes", justify="right")

    for flow in snapshot.active_flows[:_MAX_FLOWS]:
        state = str(flow.get("state", ""))
        state_text = Text(state, style=_STATE_STYLES.get(state, ""))
        table.add_row(
            _endpoint(flow.get("src_ip"), flow.get("src_port")),
            _endpoint(flow.get("dst_ip"), flow.get("dst_port")),
            str(flow.get("protocol", "")),
            state_text,
            f"{flow.get('packet_count', 0):,}",
            format_bytes(flow.get("byte_count", 0)),
        )

    return Panel(table, title="Active Connections", border_style="magenta")


def render_dashboard(
    snapshot: StatsSnapshot,
    *,
    elapsed_seconds: float | None = None,
) -> Layout:
    """Compose the full-screen dashboard layout from a statistics snapshot.

    Pure and side-effect free: the same snapshot always yields the same layout,
    which is what makes the dashboard unit-testable.

    Args:
        snapshot: The point-in-time statistics to render.
        elapsed_seconds: Optional capture duration shown in the header.

    Returns:
        A :class:`rich.layout.Layout` ready to hand to a console or ``Live``.
    """
    layout = Layout()
    layout.split_column(
        Layout(
            build_summary_panel(snapshot, elapsed_seconds=elapsed_seconds), name="header", size=3
        ),
        Layout(name="body"),
        Layout(
            Text("Press Ctrl+C to stop", justify="center", style="dim"),
            name="footer",
            size=1,
        ),
    )
    layout["body"].split_row(Layout(name="left"), Layout(name="right", ratio=2))
    layout["left"].split_column(
        Layout(build_protocol_table(snapshot), name="protocols"),
        Layout(build_ports_table(snapshot), name="ports"),
    )
    layout["right"].split_column(
        Layout(build_talkers_table(snapshot), name="talkers"),
        Layout(build_flows_table(snapshot), name="flows", ratio=2),
    )
    return layout


class TerminalDashboard:
    """Drive a live terminal dashboard from a snapshot provider.

    The dashboard is intentionally decoupled from *where* snapshots come from:
    it calls ``snapshot_provider()`` on each refresh and repaints. When a live
    capture thread is writing statistics concurrently, the provider is
    responsible for reading a consistent snapshot (e.g. under a lock).
    """

    def __init__(
        self,
        snapshot_provider: Callable[[], StatsSnapshot],
        *,
        refresh_per_second: float = 4.0,
        console: Console | None = None,
    ) -> None:
        """Initialize the dashboard.

        Args:
            snapshot_provider: Zero-arg callable returning the latest snapshot.
            refresh_per_second: How often to repaint (and poll the provider).
            console: Optional `rich` console (mainly for testing/redirection).

        Raises:
            RuntimeError: If `rich` is not installed.
        """
        if not RICH_AVAILABLE:
            msg = (
                "The 'rich' package is required for the terminal dashboard. "
                "Install it with: pip install -e '.[terminal]'"
            )
            raise RuntimeError(msg)

        self._provider = snapshot_provider
        self._refresh_per_second = refresh_per_second
        self._console = console

    def run(
        self,
        should_continue: Callable[[], bool],
        *,
        screen: bool = True,
        start_time: float | None = None,
        max_frames: int | None = None,
    ) -> int:
        """Repaint the dashboard until ``should_continue()`` is false.

        A final frame is always drawn after the loop so the last observed state
        is visible (useful when reading a finite pcap that ends quickly).

        Args:
            should_continue: Predicate polled before each frame; the loop stops
                when it returns ``False``.
            screen: Use the alternate screen buffer (full-screen mode). Disabled
                in tests so output can be captured inline.
            start_time: Reference time for the elapsed-time display. Defaults to
                the moment :meth:`run` is called.
            max_frames: Optional hard cap on refreshed frames (a safety bound for
                tests); ``None`` means run until ``should_continue`` stops it.

        Returns:
            The number of frames rendered (including the final frame).
        """
        interval = 1.0 / self._refresh_per_second if self._refresh_per_second > 0 else 0.0
        start = start_time if start_time is not None else time.time()
        console = self._console or Console()

        # We refresh manually (auto_refresh=False), so Live's own cadence is
        # unused; it still requires a positive value, hence the fallback.
        live_hz = self._refresh_per_second if self._refresh_per_second > 0 else 4.0

        frames = 0
        with Live(
            console=console,
            screen=screen,
            transient=True,
            refresh_per_second=live_hz,
            auto_refresh=False,
        ) as live:
            while should_continue():
                if max_frames is not None and frames >= max_frames:
                    break
                live.update(self._render(start), refresh=True)
                frames += 1
                if interval:
                    time.sleep(interval)

            # Always paint one last frame with the final statistics.
            live.update(self._render(start), refresh=True)
            frames += 1

        return frames

    def _render(self, start_time: float) -> Layout:
        """Fetch the latest snapshot and render one frame."""
        snapshot = self._provider()
        return render_dashboard(snapshot, elapsed_seconds=time.time() - start_time)
