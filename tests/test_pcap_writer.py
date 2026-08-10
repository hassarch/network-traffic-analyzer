"""Tests for pcap file writer."""

import tempfile
from pathlib import Path

import pytest
from scapy.all import IP, TCP, UDP, Ether, PcapReader

from storage.pcap_writer import PcapWriter, write_pcap


def create_test_packet(protocol: str = "TCP", payload: bytes = b"test") -> object:
    """Create a test packet for writing.

    Args:
        protocol: Protocol to use (TCP or UDP).
        payload: Payload data.

    Returns:
        Scapy packet.
    """
    if protocol == "TCP":
        pkt = (
            Ether() / IP(src="192.168.1.100", dst="10.0.0.1") / TCP(sport=12345, dport=80) / payload
        )
    else:
        pkt = (
            Ether() / IP(src="192.168.1.100", dst="10.0.0.1") / UDP(sport=12345, dport=53) / payload
        )

    return pkt


def test_pcap_writer_initialization() -> None:
    """Test PcapWriter initialization."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"
        writer = PcapWriter(output_path)

        assert writer.output_path == output_path
        assert not writer.append
        assert writer.sync
        assert writer.packet_count == 0
        assert not writer.is_open


def test_pcap_writer_with_str_path() -> None:
    """Test PcapWriter with string path."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = str(Path(tmpdir) / "test.pcap")
        writer = PcapWriter(output_path)

        assert writer.output_path == Path(output_path)


def test_pcap_writer_creates_parent_directory() -> None:
    """Test that writer creates parent directory if it doesn't exist."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "subdir" / "nested" / "test.pcap"

        # Parent directory should be created during init
        assert not output_path.parent.exists()

        writer = PcapWriter(output_path)

        # Now it should exist (created in __init__)
        assert output_path.parent.exists()

        with writer:
            writer.write_packet(create_test_packet())

        assert output_path.exists()


def test_write_single_packet() -> None:
    """Test writing a single packet."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"
        packet = create_test_packet()

        with PcapWriter(output_path) as writer:
            writer.write_packet(packet)
            assert writer.packet_count == 1

        # Verify file was created
        assert output_path.exists()

        # Read back and verify
        with PcapReader(str(output_path)) as reader:
            packets = list(reader)
            assert len(packets) == 1


def test_write_multiple_packets() -> None:
    """Test writing multiple packets."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"
        packets = [create_test_packet(protocol="TCP") for _ in range(10)]

        with PcapWriter(output_path) as writer:
            writer.write_packets(packets)
            assert writer.packet_count == 10

        # Read back and verify
        with PcapReader(str(output_path)) as reader:
            read_packets = list(reader)
            assert len(read_packets) == 10


def test_write_mixed_protocols() -> None:
    """Test writing packets with different protocols."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"
        packets = [
            create_test_packet(protocol="TCP", payload=b"tcp1"),
            create_test_packet(protocol="UDP", payload=b"udp1"),
            create_test_packet(protocol="TCP", payload=b"tcp2"),
            create_test_packet(protocol="UDP", payload=b"udp2"),
        ]

        with PcapWriter(output_path) as writer:
            writer.write_packets(packets)

        # Read back and verify
        with PcapReader(str(output_path)) as reader:
            read_packets = list(reader)
            assert len(read_packets) == 4


def test_append_mode() -> None:
    """Test appending to existing pcap file."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"

        # Write initial packets
        with PcapWriter(output_path, append=False) as writer:
            writer.write_packets([create_test_packet() for _ in range(5)])

        # Append more packets
        with PcapWriter(output_path, append=True) as writer:
            writer.write_packets([create_test_packet() for _ in range(3)])

        # Read back and verify total
        with PcapReader(str(output_path)) as reader:
            read_packets = list(reader)
            assert len(read_packets) == 8


def test_overwrite_mode() -> None:
    """Test overwriting existing pcap file."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"

        # Write initial packets
        with PcapWriter(output_path, append=False) as writer:
            writer.write_packets([create_test_packet() for _ in range(5)])

        # Overwrite with new packets
        with PcapWriter(output_path, append=False) as writer:
            writer.write_packets([create_test_packet() for _ in range(3)])

        # Read back and verify only new packets
        with PcapReader(str(output_path)) as reader:
            read_packets = list(reader)
            assert len(read_packets) == 3


def test_context_manager() -> None:
    """Test context manager functionality."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"
        packet = create_test_packet()

        with PcapWriter(output_path) as writer:
            assert writer.is_open
            writer.write_packet(packet)

        # Should be closed after context
        assert not writer.is_open
        assert output_path.exists()


def test_manual_open_close() -> None:
    """Test manual open/close operations."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"
        writer = PcapWriter(output_path)

        assert not writer.is_open

        writer.open()
        assert writer.is_open

        writer.write_packet(create_test_packet())

        count = writer.close()
        assert count == 1
        assert not writer.is_open


def test_write_without_open_raises_error() -> None:
    """Test that writing without opening raises error."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"
        writer = PcapWriter(output_path)

        with pytest.raises(RuntimeError, match="Writer is not open"):
            writer.write_packet(create_test_packet())


def test_double_open_raises_error() -> None:
    """Test that opening twice raises error."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"
        writer = PcapWriter(output_path)

        writer.open()

        with pytest.raises(RuntimeError, match="Writer is already open"):
            writer.open()

        writer.close()


def test_close_without_open_raises_error() -> None:
    """Test that closing without opening raises error."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"
        writer = PcapWriter(output_path)

        with pytest.raises(RuntimeError, match="Writer is not open"):
            writer.close()


def test_write_pcap_convenience_function() -> None:
    """Test write_pcap convenience function."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"
        packets = [create_test_packet() for _ in range(5)]

        count = write_pcap(packets, output_path)

        assert count == 5
        assert output_path.exists()

        # Verify
        with PcapReader(str(output_path)) as reader:
            read_packets = list(reader)
            assert len(read_packets) == 5


def test_write_pcap_with_append() -> None:
    """Test write_pcap with append mode."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"
        packets1 = [create_test_packet() for _ in range(3)]
        packets2 = [create_test_packet() for _ in range(2)]

        write_pcap(packets1, output_path, append=False)
        write_pcap(packets2, output_path, append=True)

        # Verify total
        with PcapReader(str(output_path)) as reader:
            read_packets = list(reader)
            assert len(read_packets) == 5


def test_write_pcap_creates_parent_directory() -> None:
    """Test that write_pcap creates parent directory."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "subdir" / "test.pcap"
        packets = [create_test_packet()]

        write_pcap(packets, output_path)

        assert output_path.parent.exists()
        assert output_path.exists()


def test_write_empty_packet_list() -> None:
    """Test writing empty packet list."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"

        count = write_pcap([], output_path)

        assert count == 0
        assert output_path.exists()


def test_sync_mode() -> None:
    """Test sync mode (flush immediately)."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"
        packets = [create_test_packet() for _ in range(5)]

        with PcapWriter(output_path, sync=True) as writer:
            writer.write_packets(packets)

        # File should exist and be valid
        assert output_path.exists()
        with PcapReader(str(output_path)) as reader:
            read_packets = list(reader)
            assert len(read_packets) == 5


def test_packet_count_increments() -> None:
    """Test that packet count increments correctly."""
    with tempfile.TemporaryDirectory() as tmpdir:
        output_path = Path(tmpdir) / "test.pcap"

        with PcapWriter(output_path) as writer:
            assert writer.packet_count == 0

            writer.write_packet(create_test_packet())
            assert writer.packet_count == 1

            writer.write_packet(create_test_packet())
            assert writer.packet_count == 2

            writer.write_packets([create_test_packet() for _ in range(3)])
            assert writer.packet_count == 5
