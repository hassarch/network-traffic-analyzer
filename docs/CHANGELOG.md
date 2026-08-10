# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.0] - 2026-08-10

### Added
- Phase 5: Anomaly detection system (`analysis/anomaly_detector.py`)
- `AnomalyDetector` class with three detection algorithms:
  - Port scan detection: tracks distinct ports per source IP within time window
  - Traffic spike detection: EMA-based baseline with configurable multiplier
  - Failed connection detection: monitors TCP handshake failures
- `Alert` dataclass with severity levels (LOW, MEDIUM, HIGH, CRITICAL) and types
- Alert aggregation: `get_recent_alerts()`, `get_alert_counts()`, `clear_old_alerts()`
- CLI integration: `--detect-anomalies` flag for both regular and dashboard modes
- Alerts printed to stderr during capture, summary displayed at end
- Configuration via `config/config.yaml` with tunable thresholds
- 15 anomaly detection tests (96% coverage on `analysis/anomaly_detector.py`)

### Changed
- `capture/sniffer.py`: Enhanced `_build_callback()` to support anomaly detection
- Dashboard mode now prints anomaly summary after stats display

## [0.5.0] - 2026-08-08

### Added
- Phase 4: Real-time terminal dashboard (`dashboard/terminal_ui.py`)
- `rich`-based full-screen UI: header with running totals, live packet/byte rate,
  flow count and elapsed time
- Live tables for per-protocol breakdown, top talkers, top ports (annotated with
  well-known service names), and active connections with color-coded TCP state
- Pure `render_dashboard(snapshot)` renderer, decoupled from timing and locking,
  unit-tested by rendering to a recording `rich` console
- `TerminalDashboard` driver: polls a snapshot provider on a fixed cadence via a
  `should_continue()` predicate and repaints a `rich.live.Live` display
- `--dashboard` CLI flag; capture runs on a background thread while the dashboard
  repaints on the main thread, with a lock serializing stats writes vs. snapshot reads
- `quiet` flag on `CaptureEngine` to suppress informational stdout so the live
  screen is never corrupted (errors still go to stderr)
- Graceful degradation with a clear message when the `terminal` extra (`rich`) is absent
- 24 dashboard tests (100% coverage on `dashboard/terminal_ui.py`) plus new
  `quiet`/lock tests for the capture engine

## [0.4.0] - 2026-08-08

### Added
- Phase 3: Statistics & aggregation engine (`analysis/stats.py`)
- `TrafficStats` engine: incremental per-packet aggregation, decoupled from capture
- Total packets/bytes plus per-protocol breakdowns (packets and bytes)
- Top-N talkers ranked by bytes (attributed to both source and destination)
- Top-N ports ranked by distinct connection count
- `Flow` dataclass with direction-independent 5-tuple keying (bidirectional aggregation)
- Coarse TCP state machine: SYN_SENT, ESTABLISHED, CLOSING, CLOSED, RESET
- Rolling packets/bytes-per-second rate over a sliding time window (60s default),
  driven by event timestamps for deterministic testing
- `StatsSnapshot` for point-in-time reads (dashboard/API-ready)
- `--stats` CLI flag to print an aggregated traffic summary at end of capture
- 33 stats tests covering totals, top-N ordering, flow tracking, TCP state
  transitions, and window eviction (100% coverage on `analysis/stats.py`)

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
