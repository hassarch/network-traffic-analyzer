"""Pcap file writer for exporting captured network packets.

This module provides functionality to write captured packets to pcap format files,
enabling analysis workflows where filtered or processed traffic needs to be saved.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from scapy.all import PcapWriter as ScapyPcapWriter
from scapy.all import wrpcap

if TYPE_CHECKING:
    from scapy.packet import Packet


class PcapWriter:
    """Write network packets to pcap format files.

    Provides a high-level interface for writing captured packets to pcap files,
    with support for both single-shot writes and incremental appending.
    """

    def __init__(
        self,
        output_path: Path | str,
        *,
        append: bool = False,
        sync: bool = True,
    ) -> None:
        """Initialize pcap writer.

        Args:
            output_path: Path to output pcap file.
            append: Append to existing file if True, overwrite if False.
            sync: Flush writes immediately (safer but slower).

        Raises:
            ValueError: If output path is invalid.
        """
        self.output_path = Path(output_path)
        self.append = append
        self.sync = sync

        # Create parent directory if it doesn't exist
        self.output_path.parent.mkdir(parents=True, exist_ok=True)

        # Initialize Scapy writer
        self._writer: ScapyPcapWriter | None = None
        self._packet_count = 0
        self._is_open = False

    def open(self) -> None:
        """Open the pcap file for writing.

        Raises:
            RuntimeError: If writer is already open.
        """
        if self._is_open:
            msg = "Writer is already open"
            raise RuntimeError(msg)

        # Scapy's PcapWriter handles append mode
        self._writer = ScapyPcapWriter(
            str(self.output_path),
            append=self.append,
            sync=self.sync,
        )
        self._is_open = True

    def write_packet(self, packet: Packet) -> None:
        """Write a single packet to the pcap file.

        Args:
            packet: Scapy packet to write.

        Raises:
            RuntimeError: If writer is not open.
        """
        if not self._is_open or self._writer is None:
            msg = "Writer is not open. Call open() first."
            raise RuntimeError(msg)

        self._writer.write(packet)
        self._packet_count += 1

    def write_packets(self, packets: list[Packet]) -> None:
        """Write multiple packets to the pcap file.

        Args:
            packets: List of Scapy packets to write.

        Raises:
            RuntimeError: If writer is not open.
        """
        if not self._is_open or self._writer is None:
            msg = "Writer is not open. Call open() first."
            raise RuntimeError(msg)

        for packet in packets:
            self._writer.write(packet)
            self._packet_count += 1

    def close(self) -> int:
        """Close the pcap file and finalize writes.

        Returns:
            Number of packets written.

        Raises:
            RuntimeError: If writer is not open.
        """
        if not self._is_open:
            msg = "Writer is not open"
            raise RuntimeError(msg)

        if self._writer is not None:
            self._writer.close()
            self._writer = None

        self._is_open = False
        return self._packet_count

    def __enter__(self) -> PcapWriter:  # noqa: PYI034
        """Context manager entry."""
        self.open()
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        """Context manager exit."""
        if self._is_open:
            self.close()

    @property
    def packet_count(self) -> int:
        """Get the number of packets written so far."""
        return self._packet_count

    @property
    def is_open(self) -> bool:
        """Check if the writer is currently open."""
        return self._is_open


def write_pcap(
    packets: list[Packet],
    output_path: Path | str,
    *,
    append: bool = False,
) -> int:
    """Write packets to a pcap file (convenience function).

    This is a simple wrapper that opens a writer, writes all packets,
    and closes the file in one call.

    Args:
        packets: List of Scapy packets to write.
        output_path: Path to output pcap file.
        append: Append to existing file if True, overwrite if False.

    Returns:
        Number of packets written.

    Example:
        >>> packets = [...]
        >>> count = write_pcap(packets, "output.pcap")
        >>> print(f"Wrote {count} packets")
    """
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Use Scapy's wrpcap for simple one-shot writes
    wrpcap(str(output_path), packets, append=append)

    return len(packets)
