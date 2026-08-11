# Network Traffic Analyzer

A production-quality network traffic analyzer that captures live network packets, parses protocol headers, and presents real-time statistics, visualizations, and anomaly alerts.

**Current Version:** v0.7.0

[![Tests](https://img.shields.io/badge/tests-213%20passing-brightgreen)]()
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)]()
[![License](https://img.shields.io/badge/license-TBD-lightgrey)]()

---

## 🚀 Quick Start

```bash
cd ~/Desktop/Dev/Network-traffic
source venv/bin/activate
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard
```

**📖 New here?** Start with [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) or [NAVIGATION.md](NAVIGATION.md)

---

## 📚 Documentation

### Quick Links
- 📖 **[Getting Started](docs/GETTING_STARTED.md)** - Start here!
- ⚡ **[Quick Start](docs/QUICKSTART.md)** - 5-minute setup
- 📘 **[How to Run](docs/HOW_TO_RUN.md)** - Complete usage guide
- 🗺️ **[Navigation Guide](NAVIGATION.md)** - Find anything quickly
- 📊 **[Project Overview](PROJECT_OVERVIEW.md)** - Complete project info

### Technical Documentation
- 🏗️ **[Architecture](docs/ARCHITECTURE.md)** - System design
- 🤝 **[Contributing](docs/CONTRIBUTING.md)** - Developer guide
- 🌳 **[Branch Structure](docs/BRANCH_STRUCTURE.md)** - Git workflow
- 📁 **[Project Organization](docs/PROJECT_ORGANIZATION.md)** - File structure

### Release Information
- 📝 **[Changelog](CHANGELOG.md)** - Version history
- 🚀 **[Release Notes](docs/releases/)** - Detailed release notes
- 📊 **[Phase Summaries](docs/phase-summaries/)** - Implementation details

**Complete documentation index:** [docs/README.md](docs/README.md)

---

## Features & Status

### Completed Phases ✅

- [x] **Phase 0:** Project scaffolding
- [x] **Phase 1:** Packet capture (MVP)
- [x] **Phase 2:** Protocol parsing
- [x] **Phase 3:** Statistics & aggregation
- [x] **Phase 4:** Terminal dashboard
- [x] **Phase 5:** Anomaly detection & alerts
- [x] **Phase 7:** Export & filtering

### Future Enhancements 🔮

- [ ] **Phase 6:** Web dashboard (optional)
- [ ] **Phase 8:** Production polish
- [ ] Advanced analytics and ML-based detection
- [ ] Distributed capture and analysis
- [ ] REST API for integration

## Core Features

### 📡 Packet Capture (Phase 1)
- Live packet capture from network interfaces
- Read and analyze pcap files
- BPF filter support for targeted capture
- Privilege checking with clear error messages
- Graceful shutdown handling
- Real-time statistics

### 🔍 Protocol Parsing (Phase 2)
- **Link Layer:** Ethernet, ARP
- **Network Layer:** IPv4, IPv6
- **Transport Layer:** TCP, UDP, ICMP
- **Application Layer:** DNS, HTTP
- Canonical TCP flag decoding
- Malformed packet handling

### 📊 Statistics Engine (Phase 3)
- Per-protocol breakdown
- Top talkers by traffic volume
- Top ports by connection count
- Active flow tracking
- TCP state machine
- Rolling rate calculations

### 🖥️ Terminal Dashboard (Phase 4)
- Real-time full-screen UI
- Live packet/byte rates
- Protocol breakdown table
- Top talkers visualization
- Active connections with TCP states
- Service name resolution

### 🔐 Anomaly Detection (Phase 5)
- **Port scan detection** - Identifies rapid port probing
- **Traffic spike detection** - EMA-based baseline monitoring
- **Failed connection detection** - Tracks handshake failures
- Multi-level severity (LOW, MEDIUM, HIGH, CRITICAL)
- Real-time alerts with evidence
- Configurable thresholds

### 💾 Export & Filtering (Phase 7)
- **Pcap Export:** Save packets to industry-standard format
- **Alert Export:** JSON, CSV, and Markdown formats
- **Advanced Filtering:** Expression-based syntax
  - Comparison: `==`, `!=`, `>`, `>=`, `<`, `<=`
  - Membership: `in [...]`
  - String matching: `contains`
  - Logical: `and`, `or`, `not`
- Filter by protocol, IP, port, size, flags, TTL
- Works with live capture and file reading

## Requirements

- Python 3.10+
- Root/administrator privileges (required for live packet capture)
- Supported platforms: Linux (primary), macOS (stretch goal)

## Installation

```bash
# Clone the repository
git clone <repository-url>
cd network-traffic-analyzer

# Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install the package (runtime deps) plus dev + terminal extras
pip install -e ".[dev,terminal]"

# Install pre-commit hooks (for development)
pre-commit install
```

## Quick Start

```bash
# Read packets from a sample pcap file (no sudo required)
python -m capture.sniffer --pcap tests/fixtures/sample.pcap

# Capture live traffic (requires root/sudo)
sudo python -m capture.sniffer --interface eth0

# Capture with verbose output
sudo python -m capture.sniffer --interface eth0 --verbose

# Capture with BPF filter
sudo python -m capture.sniffer --interface eth0 --filter "tcp port 80"

# Live terminal dashboard (requires the `terminal` extra: pip install -e ".[terminal]")
sudo python -m capture.sniffer --interface eth0 --dashboard

# Replay a pcap into the dashboard (no sudo required)
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard

# Enable anomaly detection with statistics
sudo python -m capture.sniffer --interface eth0 --detect-anomalies --stats

# Dashboard with anomaly detection (comprehensive monitoring)
sudo python -m capture.sniffer --interface eth0 --dashboard --detect-anomalies
```

## Usage

### Packet Capture

The capture module provides both live network capture and pcap file reading:

```bash
# Basic live capture
sudo python -m capture.sniffer --interface <interface_name>

# Read from pcap file
python -m capture.sniffer --pcap path/to/file.pcap

# With BPF filter (capture only HTTP traffic)
sudo python -m capture.sniffer --interface eth0 --filter "tcp port 80"

# With BPF filter (capture traffic to/from specific host)
sudo python -m capture.sniffer --interface eth0 --filter "host 192.168.1.1"

# Verbose mode (print each packet)
sudo python -m capture.sniffer --interface eth0 --verbose

# Aggregate traffic statistics and print a summary at the end
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --stats

# Enable anomaly detection
sudo python -m capture.sniffer --interface eth0 --detect-anomalies --stats

# Combine all features: dashboard + anomaly detection
sudo python -m capture.sniffer --interface eth0 --dashboard --detect-anomalies
```

### Terminal Dashboard

The `--dashboard` flag opens a live, full-screen terminal UI (built on `rich`)
that repaints several times a second with running totals, live packet/byte rate,
a per-protocol breakdown, top talkers, top ports, and the active-connections
table with color-coded TCP state. It works for both live capture and pcap replay:

```bash
# Live dashboard (root required for live capture)
sudo python -m capture.sniffer --interface eth0 --dashboard

# Dashboard fed by a pcap replay
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard
```

The dashboard needs the `terminal` extra (`pip install -e ".[terminal]"`). If
`rich` is not installed, the tool prints a clear message and exits without
starting the dashboard. Press `Ctrl+C` to stop; a final summary is printed on exit.

**Finding Your Interface:**
```bash
# Linux
ip link show
# or
ifconfig

# macOS
ifconfig
# Common interfaces: en0 (Wi-Fi), en1 (Ethernet)
```

**Stop Capture:**
- Press `Ctrl+C` to stop capture gracefully
- Statistics will be printed automatically on exit

## Contributing

We welcome contributions! Please see our [Contributing Guide](docs/CONTRIBUTING.md) for details on:

- Setting up the development environment
- Coding standards and conventions
- Testing requirements
- Git workflow and branch structure
- Pull request process

## Project Statistics

- **Version:** v0.7.0 (Export & Filtering)
- **Tests:** 213 (all passing)
- **Code Coverage:** >90%
- **Python Version:** 3.10+
- **Active Branches:** 7 (1 main + 6 feature)
- **Total Commits:** 50+
- **Documentation:** 21 markdown files

## Testing

The project has comprehensive test coverage with 213 tests:

```bash
# Run all tests
pytest

# Run with verbose output
pytest -v

# Run with coverage
pytest --cov=. --cov-report=html

# Run specific test file
pytest tests/test_sniffer.py
```

**Test Coverage:**
- Packet capture engine: 26 tests
- Protocol parser: 102 tests
- Statistics engine: 37 tests
- Terminal dashboard: 17 tests
- Anomaly detector: 15 tests
- Pcap writer: 19 tests
- Alert exporter: 18 tests
- Filter engine: 40 tests

**Total: 213 tests, all passing ✅**

## Project Structure

```
network-traffic-analyzer/
├── README.md             # This file - project overview
├── CHANGELOG.md          # Complete version history
├── NAVIGATION.md         # Quick navigation guide
├── PROJECT_OVERVIEW.md   # Detailed project information
│
├── capture/              # Packet capture and parsing
│   ├── sniffer.py        # Capture engine & CLI
│   ├── parser.py         # Protocol parser
│   └── __main__.py       # CLI entry point
│
├── analysis/             # Statistics and anomaly detection
│   ├── stats.py          # Traffic statistics
│   ├── anomaly_detector.py    # Anomaly detection
│   ├── alert_exporter.py      # Alert export (JSON/CSV/MD)
│   ├── filter_engine.py       # Advanced filtering
│   └── config.py         # Configuration loader
│
├── storage/              # Data export
│   └── pcap_writer.py    # Pcap file export
│
├── dashboard/            # Terminal UI
│   └── terminal_ui.py    # Real-time dashboard
│
├── config/               # Configuration files
│   └── config.yaml       # Main configuration
│
├── tests/                # Test suite (213 tests)
│   ├── fixtures/         # Test data files
│   └── test_*.py         # Test modules
│
└── docs/                 # Documentation
    ├── GETTING_STARTED.md     # User entry point
    ├── QUICKSTART.md          # 5-minute guide
    ├── HOW_TO_RUN.md          # Complete usage
    ├── ARCHITECTURE.md        # System design
    ├── CONTRIBUTING.md        # Developer guide
    ├── BRANCH_STRUCTURE.md    # Git workflow
    ├── PROJECT_ORGANIZATION.md # File structure
    ├── releases/              # Release notes
    │   └── RELEASE_v0.7.0.md
    └── phase-summaries/       # Implementation details
        ├── PHASE_5_SUMMARY.md
        └── PHASE_7_*.md
```

## Legal & Ethical Use

⚠️ **IMPORTANT**: This tool must only be used on networks you own or have explicit written permission to monitor. Unauthorized network monitoring may be illegal in your jurisdiction.

## License

*To be determined*
