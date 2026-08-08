"""Unit tests for the packet capture engine (:mod:`capture.sniffer`).

These tests exercise the privilege-free offline path using the checked-in
``tests/fixtures/sample.pcap`` fixture, plus the CLI and error handling. Live
capture (``sniff_live``) is validated via mocking so the suite needs no root
privileges and no real network interface.
"""

from __future__ import annotations

import errno
from pathlib import Path
from unittest import mock

import pytest
from scapy.error import Scapy_Exception

from capture.sniffer import (
    EXIT_PERMISSION,
    CaptureStats,
    PacketSniffer,
    PrivilegeError,
    build_arg_parser,
    main,
)

FIXTURE = Path(__file__).parent / "fixtures" / "sample.pcap"

# Known properties of the checked-in fixture (see conftest/fixtures README).
EXPECTED_PACKETS = 10
EXPECTED_BYTES = 594


@pytest.fixture
def pcap_path() -> str:
    """Absolute path to the sample capture, skipping if it is missing."""
    if not FIXTURE.exists():
        pytest.skip(f"fixture not found: {FIXTURE}")
    return str(FIXTURE)


class TestCaptureStats:
    """Tests for the :class:`CaptureStats` accumulator."""

    def test_starts_at_zero(self) -> None:
        stats = CaptureStats()
        assert stats.packet_count == 0
        assert stats.byte_count == 0

    def test_record_accumulates(self) -> None:
        stats = CaptureStats()
        stats.record(100)
        stats.record(40)
        assert stats.packet_count == 2
        assert stats.byte_count == 140


class TestReadPcap:
    """Tests for the offline ``.pcap`` reading path."""

    def test_counts_all_packets(self, pcap_path: str) -> None:
        sniffer = PacketSniffer(pcap_path=pcap_path)
        stats = sniffer.run()
        assert stats.packet_count == EXPECTED_PACKETS
        assert stats.byte_count == EXPECTED_BYTES

    def test_callback_invoked_per_packet(self, pcap_path: str) -> None:
        seen: list[object] = []
        sniffer = PacketSniffer(pcap_path=pcap_path, callback=seen.append)
        sniffer.run()
        assert len(seen) == EXPECTED_PACKETS

    def test_count_limit_stops_early(self, pcap_path: str) -> None:
        sniffer = PacketSniffer(pcap_path=pcap_path, count=3)
        stats = sniffer.run()
        assert stats.packet_count == 3

    def test_stop_request_halts_reading(self, pcap_path: str) -> None:
        sniffer = PacketSniffer(pcap_path=pcap_path)

        def _stop_after_first(_packet: object) -> None:
            sniffer.request_stop()

        sniffer.callback = _stop_after_first
        stats = sniffer.run()
        assert stats.packet_count == 1

    def test_missing_file_raises(self) -> None:
        sniffer = PacketSniffer(pcap_path="/nonexistent/does-not-exist.pcap")
        with pytest.raises(FileNotFoundError):
            sniffer.run()

    def test_read_pcap_requires_path(self) -> None:
        sniffer = PacketSniffer()
        with pytest.raises(ValueError, match="pcap_path"):
            sniffer.read_pcap()


class TestSniffLive:
    """Tests for the live-capture path (Scapy ``sniff`` is mocked)."""

    def test_requires_interface(self) -> None:
        sniffer = PacketSniffer()
        with pytest.raises(ValueError, match="interface"):
            sniffer.sniff_live()

    def test_invokes_scapy_sniff(self) -> None:
        sniffer = PacketSniffer(interface="eth0", bpf_filter="tcp", count=5)
        with mock.patch("scapy.sendrecv.sniff") as sniff:
            sniffer.sniff_live()
        sniff.assert_called_once()
        kwargs = sniff.call_args.kwargs
        assert kwargs["iface"] == "eth0"
        assert kwargs["filter"] == "tcp"
        assert kwargs["count"] == 5
        assert kwargs["store"] is False

    def test_permission_error_becomes_privilege_error(self) -> None:
        sniffer = PacketSniffer(interface="eth0")
        with (
            mock.patch("scapy.sendrecv.sniff", side_effect=PermissionError()),
            pytest.raises(PrivilegeError, match="privileges"),
        ):
            sniffer.sniff_live()

    def test_eperm_oserror_becomes_privilege_error(self) -> None:
        sniffer = PacketSniffer(interface="eth0")
        err = OSError(errno.EPERM, "Operation not permitted")
        with (
            mock.patch("scapy.sendrecv.sniff", side_effect=err),
            pytest.raises(PrivilegeError),
        ):
            sniffer.sniff_live()

    def test_other_oserror_propagates(self) -> None:
        sniffer = PacketSniffer(interface="eth0")
        err = OSError(errno.ENODEV, "No such device")
        with (
            mock.patch("scapy.sendrecv.sniff", side_effect=err),
            pytest.raises(OSError, match="No such device"),
        ):
            sniffer.sniff_live()

    def test_scapy_permission_exception_becomes_privilege_error(self) -> None:
        sniffer = PacketSniffer(interface="eth0")
        err = Scapy_Exception("Operation not permitted")
        with (
            mock.patch("scapy.sendrecv.sniff", side_effect=err),
            pytest.raises(PrivilegeError),
        ):
            sniffer.sniff_live()


class TestArgParser:
    """Tests for CLI argument parsing rules."""

    def test_requires_a_source(self) -> None:
        parser = build_arg_parser()
        with pytest.raises(SystemExit):
            parser.parse_args([])

    def test_interface_and_read_are_mutually_exclusive(self) -> None:
        parser = build_arg_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["--interface", "eth0", "--read", "x.pcap"])

    def test_read_parses(self) -> None:
        parser = build_arg_parser()
        args = parser.parse_args(["--read", "x.pcap", "--count", "7"])
        assert args.pcap_path == "x.pcap"
        assert args.count == 7


class TestMain:
    """Tests for the ``main`` CLI entry point end to end."""

    def test_read_pcap_prints_and_succeeds(
        self, pcap_path: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        exit_code = main(["--read", pcap_path])
        assert exit_code == 0
        out = capsys.readouterr().out
        # One line per packet on stdout.
        assert out.count("ts=") == EXPECTED_PACKETS

    def test_missing_file_returns_error(self, capsys: pytest.CaptureFixture[str]) -> None:
        exit_code = main(["--read", "/nope/missing.pcap"])
        assert exit_code == 1
        assert "no such file" in capsys.readouterr().err

    def test_privilege_error_returns_permission_code(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with mock.patch("scapy.sendrecv.sniff", side_effect=PermissionError()):
            exit_code = main(["--interface", "eth0"])
        assert exit_code == EXIT_PERMISSION
        assert "privileges" in capsys.readouterr().err
