# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-08-08

### Added
- Phase 2: Protocol parsing layer (`capture/parser.py`)
- `PacketEvent` dataclass: a flat, serializable, protocol-agnostic view of a packet
- Parsing for Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS, and plaintext HTTP
- Canonical TCP flag decoding with stable ordering (e.g. `SYN,ACK`)
- DNS query/response name extraction (Scapy `PacketListField`-aware)
- Opportunistic plaintext HTTP request parsing (method + `Host` header)
- `parse_many()` batch helper and one-line `PacketEvent.summary()`
- Graceful handling of malformed/truncated frames (logged at DEBUG, skipped)
- Verbose capture mode now prints parsed per-packet summaries
- 33 parser tests including a 1000-packet bulk classification check (>=99% accuracy)

### Changed
- `print_packet_info()` now renders parsed protocol/endpoint summaries via the parser

## [0.2.0] - 2026-08-06

### Added
- Phase 1: Packet capture engine
- Live network capture using Scapy AsyncSniffer
- Read packets from .pcap files
- BPF filter support for capture filtering
- Privilege checking with informative error messages
- Signal handlers for graceful shutdown (SIGINT, SIGTERM)
- Capture statistics (packets, bytes, throughput, duration)
- CLI interface with argparse
- Comprehensive test suite (22 tests, 73% coverage)
- Sample pcap file generation for testing

## [0.1.0] - 2026-08-06

### Added
- Phase 0: Project scaffolding
- Git repository initialization
- Project folder structure
- Development tooling setup (black, ruff, pre-commit)
- Pytest configuration with PYTHONPATH support
- Documentation skeleton (README, CHANGELOG, CONTRIBUTING, ARCHITECTURE)
