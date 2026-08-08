"""Tests for packet capture module."""

from __future__ import annotations

import time
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import MagicMock, patch

import pytest
from scapy.all import IP, TCP, Ether, Packet, wrpcap

if TYPE_CHECKING:
    from typing_extensions import Self

from capture.sniffer import (
    CaptureEngine,
    CaptureStats,
    PrivilegeError,
    _build_callback,
)


@pytest.fixture
def sample_pcap(tmp_path: Path) -> Path:
    """Create a sample pcap file for testing.

    Args:
        tmp_path: Pytest temporary directory fixture.

    Returns:
        Path to the created pcap file.
    """
    pcap_file = tmp_path / "test.pcap"

    # Create sample packets
    packets = []
    for i in range(10):
        pkt = Ether() / IP(dst=f"192.168.1.{i}") / TCP(dport=80 + i, sport=12345)
        packets.append(pkt)

    wrpcap(str(pcap_file), packets)
    return pcap_file


def test_capture_stats_initialization() -> None:
    """Test CaptureStats dataclass initialization."""
    stats = CaptureStats()
    assert stats.packets_captured == 0
    assert stats.packets_dropped == 0
    assert stats.bytes_captured == 0
    assert stats.start_time == 0.0
    assert stats.last_packet_time == 0.0


def test_capture_engine_requires_interface_or_pcap() -> None:
    """Test that CaptureEngine requires exactly one of interface or pcap_file."""
    # Neither provided
    with pytest.raises(ValueError, match="Must provide exactly one"):
        CaptureEngine()

    # Both provided
    with pytest.raises(ValueError, match="Must provide exactly one"):
        CaptureEngine(interface="eth0", pcap_file=Path("test.pcap"))


def test_capture_engine_initialization_with_interface() -> None:
    """Test CaptureEngine initialization with interface."""
    engine = CaptureEngine(interface="eth0")
    assert engine.interface == "eth0"
    assert engine.pcap_file is None
    assert engine.filter_str == ""
    assert not engine.is_running()


def test_capture_engine_initialization_with_pcap() -> None:
    """Test CaptureEngine initialization with pcap file."""
    pcap_path = Path("test.pcap")
    engine = CaptureEngine(pcap_file=pcap_path)
    assert engine.interface is None
    assert engine.pcap_file == pcap_path
    assert not engine.is_running()


def test_capture_engine_with_filter() -> None:
    """Test CaptureEngine initialization with BPF filter."""
    engine = CaptureEngine(interface="eth0", filter_str="tcp port 80")
    assert engine.filter_str == "tcp port 80"


def test_capture_engine_with_callback() -> None:
    """Test CaptureEngine with packet callback."""
    callback = MagicMock()
    engine = CaptureEngine(interface="eth0", packet_callback=callback)
    assert engine.packet_callback == callback


@patch("capture.sniffer.os.geteuid")
def test_check_privileges_as_root(mock_geteuid: MagicMock) -> None:
    """Test privilege checking when running as root."""
    mock_geteuid.return_value = 0
    assert CaptureEngine.check_privileges() is True


@patch("capture.sniffer.os.geteuid")
def test_check_privileges_as_normal_user(mock_geteuid: MagicMock) -> None:
    """Test privilege checking when running as normal user."""
    mock_geteuid.return_value = 1000
    assert CaptureEngine.check_privileges() is False


@patch("capture.sniffer.os.geteuid")
def test_require_privileges_raises_when_insufficient(mock_geteuid: MagicMock) -> None:
    """Test that require_privileges raises PrivilegeError when not root."""
    mock_geteuid.return_value = 1000
    with pytest.raises(PrivilegeError, match="requires root/administrator privileges"):
        CaptureEngine.require_privileges()


@patch("capture.sniffer.os.geteuid")
def test_require_privileges_passes_when_sufficient(mock_geteuid: MagicMock) -> None:
    """Test that require_privileges doesn't raise when running as root."""
    mock_geteuid.return_value = 0
    CaptureEngine.require_privileges()  # Should not raise


def test_read_pcap_file(sample_pcap: Path) -> None:
    """Test reading packets from a pcap file."""
    packets_received = []

    def callback(packet: Packet) -> None:
        packets_received.append(packet)

    engine = CaptureEngine(pcap_file=sample_pcap, packet_callback=callback)
    engine.read_pcap_file()

    assert len(packets_received) == 10
    assert engine.stats.packets_captured == 10
    assert engine.stats.bytes_captured > 0
    assert not engine.is_running()


def test_read_pcap_file_nonexistent() -> None:
    """Test reading from a nonexistent pcap file."""
    engine = CaptureEngine(pcap_file=Path("/nonexistent/file.pcap"))

    with pytest.raises(FileNotFoundError, match="Pcap file not found"):
        engine.read_pcap_file()


def test_read_pcap_file_without_callback(sample_pcap: Path) -> None:
    """Test reading pcap file without callback still updates stats."""
    engine = CaptureEngine(pcap_file=sample_pcap)
    engine.read_pcap_file()

    assert engine.stats.packets_captured == 10
    assert engine.stats.bytes_captured > 0


def test_packet_handler_updates_stats(sample_pcap: Path) -> None:
    """Test that packet handler correctly updates statistics."""
    engine = CaptureEngine(pcap_file=sample_pcap)

    # Create a test packet
    test_packet = Ether() / IP(dst="192.168.1.1") / TCP(dport=80)
    packet_size = len(test_packet)

    engine.stats.start_time = time.time()
    engine._packet_handler(test_packet)

    assert engine.stats.packets_captured == 1
    assert engine.stats.bytes_captured == packet_size
    assert engine.stats.last_packet_time > 0


def test_packet_handler_with_callback_error(sample_pcap: Path) -> None:
    """Test that packet handler continues despite callback errors."""

    def failing_callback(_packet: Packet) -> None:
        msg = "Callback error"
        raise ValueError(msg)

    engine = CaptureEngine(pcap_file=sample_pcap, packet_callback=failing_callback)

    # Should not raise, but stats should still update
    test_packet = Ether() / IP(dst="192.168.1.1") / TCP(dport=80)
    engine._packet_handler(test_packet)

    assert engine.stats.packets_captured == 1


def test_capture_engine_cannot_start_twice() -> None:
    """Test that capture cannot be started when already running."""
    engine = CaptureEngine(pcap_file=Path("test.pcap"))
    engine._running = True

    with pytest.raises(RuntimeError, match="already running"):
        engine.read_pcap_file()


@patch("capture.sniffer.os.geteuid")
@patch("capture.sniffer.AsyncSniffer")
def test_start_live_capture_requires_privileges(
    mock_geteuid: MagicMock, mock_sniffer: MagicMock  # noqa: ARG001
) -> None:
    """Test that live capture checks for privileges."""
    mock_geteuid.return_value = 1000  # Non-root

    engine = CaptureEngine(interface="eth0")

    with pytest.raises(PrivilegeError):
        engine.start_live_capture()


@patch("capture.sniffer.AsyncSniffer")
@patch("capture.sniffer.os.geteuid")
def test_start_live_capture_with_privileges(
    mock_geteuid: MagicMock, mock_sniffer_class: MagicMock
) -> None:
    """Test starting live capture with sufficient privileges."""
    mock_geteuid.return_value = 0  # Root
    mock_sniffer = MagicMock()
    mock_sniffer_class.return_value = mock_sniffer

    engine = CaptureEngine(interface="eth0")
    engine.start_live_capture()

    assert engine.is_running()
    mock_sniffer.start.assert_called_once()


@patch("capture.sniffer.AsyncSniffer")
@patch("capture.sniffer.os.geteuid")
def test_stop_live_capture(mock_geteuid: MagicMock, mock_sniffer_class: MagicMock) -> None:
    """Test stopping live capture."""
    mock_geteuid.return_value = 0
    mock_sniffer = MagicMock()
    mock_sniffer_class.return_value = mock_sniffer

    engine = CaptureEngine(interface="eth0")
    engine.start_live_capture()
    engine.stop()

    assert not engine.is_running()
    mock_sniffer.stop.assert_called_once()


def test_stop_when_not_running() -> None:
    """Test that stop() is safe to call when not running."""
    engine = CaptureEngine(interface="eth0")
    engine.stop()  # Should not raise
    assert not engine.is_running()


@patch("capture.sniffer.AsyncSniffer")
@patch("capture.sniffer.os.geteuid")
def test_capture_with_filter(mock_geteuid: MagicMock, mock_sniffer_class: MagicMock) -> None:
    """Test that BPF filter is passed to sniffer."""
    mock_geteuid.return_value = 0
    mock_sniffer = MagicMock()
    mock_sniffer_class.return_value = mock_sniffer

    engine = CaptureEngine(interface="eth0", filter_str="tcp port 80")
    engine.start_live_capture()

    # Verify filter was passed to AsyncSniffer
    call_kwargs = mock_sniffer_class.call_args[1]
    assert call_kwargs["filter"] == "tcp port 80"


def test_print_stats(sample_pcap: Path, capsys: pytest.CaptureFixture) -> None:
    """Test that print_stats outputs statistics."""
    engine = CaptureEngine(pcap_file=sample_pcap)
    engine.read_pcap_file()

    captured = capsys.readouterr()
    assert "CAPTURE STATISTICS" in captured.out
    assert "Packets captured:" in captured.out
    assert "Bytes captured:" in captured.out
    assert "Duration:" in captured.out


def test_quiet_suppresses_informational_output(
    sample_pcap: Path, capsys: pytest.CaptureFixture
) -> None:
    """In quiet mode, the INFO lines and end-of-run stats table are suppressed."""
    engine = CaptureEngine(pcap_file=sample_pcap, quiet=True)
    engine.read_pcap_file()

    captured = capsys.readouterr()
    assert captured.out == ""
    # Packets are still processed even though nothing is printed.
    assert engine.stats.packets_captured == 10


def test_quiet_still_reports_callback_errors_to_stderr(
    sample_pcap: Path, capsys: pytest.CaptureFixture
) -> None:
    """Quiet mode gates informational stdout only; errors still reach stderr."""

    def boom(_packet: Packet) -> None:
        msg = "callback failed"
        raise ValueError(msg)

    engine = CaptureEngine(pcap_file=sample_pcap, quiet=True, packet_callback=boom)
    engine.read_pcap_file()

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "[ERROR]" in captured.err


def test_build_callback_none_when_no_consumers() -> None:
    """No verbose printing and no stats engine means no callback is needed."""
    assert _build_callback(verbose=False, stats_engine=None) is None


def test_build_callback_updates_stats_under_lock(sample_pcap: Path) -> None:
    """The stats update runs inside the provided lock (context manager entered)."""
    from analysis.stats import TrafficStats

    class TrackingLock:
        """Minimal context manager that records enter/exit counts."""

        def __init__(self) -> None:
            self.entered = 0
            self.exited = 0

        def __enter__(self) -> Self:
            self.entered += 1
            return self

        def __exit__(self, *_exc: object) -> None:
            self.exited += 1

    stats = TrafficStats()
    lock = TrackingLock()
    callback = _build_callback(verbose=False, stats_engine=stats, lock=lock)
    assert callback is not None

    engine = CaptureEngine(pcap_file=sample_pcap, packet_callback=callback, quiet=True)
    engine.read_pcap_file()

    # Every packet acquired and released the lock, and stats were aggregated.
    assert stats.total_packets == 10
    assert lock.entered == 10
    assert lock.exited == 10
