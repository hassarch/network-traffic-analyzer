# Network Traffic Analyzer

A production-quality network traffic analyzer that captures live network packets, parses protocol headers, and presents real-time statistics, visualizations, and anomaly alerts.

**Current Version:** v0.7.0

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

- 📖 **[Getting Started](docs/GETTING_STARTED.md)** - Start here!
- ⚡ **[Quick Start](docs/QUICKSTART.md)** - 5-minute setup
- 📘 **[How to Run](docs/HOW_TO_RUN.md)** - Complete usage guide
- 🗺️ **[Navigation Guide](NAVIGATION.md)** - Find anything quickly
- 📊 **[Project Overview](PROJECT_OVERVIEW.md)** - Complete project info
- 🏗️ **[Architecture](docs/ARCHITECTURE.md)** - System design
- 🤝 **[Contributing](docs/CONTRIBUTING.md)** - Developer guide
- 📝 **[Changelog](docs/CHANGELOG.md)** - Version history

**Complete documentation index:** [docs/README.md](docs/README.md)

---

## Features (Current Status)

- [x] Phase 0: Project scaffolding ✓
- [x] Phase 1: Packet capture (MVP) ✓
- [x] Phase 2: Protocol parsing (Ethernet, IP, TCP, UDP, ICMP, DNS, HTTP) ✓
- [x] Phase 3: Statistics & aggregation ✓
- [x] Phase 4: Terminal dashboard ✓
- [x] Phase 5: Anomaly detection & alerts ✓
- [x] Phase 7: Export & filtering ✓
- [ ] Phase 6: Web dashboard (optional)
- [ ] Phase 8: Production polish

### Phase 1 - Packet Capture
- Live packet capture from network interfaces using Scapy
- Read and analyze packets from .pcap files
- BPF filter support for targeted capture
- Privilege checking with clear error messages
- Signal handling for graceful shutdown (SIGINT, SIGTERM)
- Real-time capture statistics (packets, bytes, throughput)
- CLI interface with multiple options

### Phase 2 - Protocol Parsing
- Normalizes raw Scapy packets into flat, serializable `PacketEvent` records
- Link layer: Ethernet, ARP
- Network layer: IPv4, IPv6 (hop limit recorded as TTL)
- Transport layer: TCP (with decoded flags), UDP, ICMP
- Application layer: DNS queries/responses, opportunistic plaintext HTTP (method + Host)
- Canonical TCP flag decoding (e.g. `SYN,ACK`) with stable ordering
- Malformed/truncated frames are logged at DEBUG and skipped, never fatal
- Parsing is fully decoupled from capture, so it is unit-tested without live traffic
- Verbose capture mode prints a rich one-line summary per packet

### Phase 3 - Statistics & Aggregation
- Incremental stats engine (`analysis/stats.py`) that consumes `PacketEvent`s
- Totals and per-protocol breakdown (packets and bytes)
- Top talkers ranked by bytes (attributed to both endpoints)
- Top ports ranked by distinct connection count
- Active flows table keyed by a direction-independent 5-tuple, with a coarse
  TCP state machine (SYN_SENT → ESTABLISHED → CLOSING/CLOSED/RESET)
- Rolling packets/bytes-per-second rate over a sliding time window
- Fully decoupled from capture (events in, stats out) and unit-tested with
  synthetic sequences
- `--stats` CLI flag prints an aggregated summary at the end of a capture

### Phase 4 - Terminal Dashboard
- Live, full-screen terminal UI (`dashboard/terminal_ui.py`) built on `rich`
- Header panel with running totals, live packet/byte rate, flow count and elapsed time
- Live tables for per-protocol breakdown, top talkers, top ports (with service names),
  and active connections with color-coded TCP state
- Pure `render_dashboard(snapshot)` renderer decoupled from timing, unit-tested by
  rendering to a recording `rich` console (no live capture needed)
- `TerminalDashboard` polls a snapshot provider on a fixed cadence under a lock, so
  the live read never races the capture thread's writes
- `--dashboard` CLI flag; degrades with a clear message if the `terminal` extra
  (`rich`) is not installed

### Phase 5 - Anomaly Detection
- Real-time anomaly detection system (`analysis/anomaly_detector.py`)
- **Port scan detection**: identifies sources contacting many distinct ports in a short window
- **Traffic spike detection**: EMA-based baseline monitoring with configurable multiplier
- **Failed connection detection**: tracks TCP handshake failures (SYN without established)
- Alert system with severity levels (LOW, MEDIUM, HIGH, CRITICAL)
- Alert aggregation methods: recent alerts, counts by type, automatic cleanup
- CLI integration via `--detect-anomalies` flag (works with both standard and dashboard modes)
- Configurable thresholds in `config/config.yaml`

### Phase 7 - Export & Filtering
- **Pcap export**: Save captured packets to pcap format with `--output` flag
- **Alert export**: Export security alerts in multiple formats (JSON, CSV, Markdown)
- **Advanced filtering**: Expression-based packet filtering with `--export-filter`
- Filter by protocol, IP addresses, ports, packet size, TCP flags, TTL
- Support for comparison operators: `==`, `!=`, `>`, `>=`, `<`, `<=`
- Support for membership: `in [value1, value2]`
- Support for string matching: `contains "substring"`
- Support for logical operators: `and`, `or`, `not`
- Works with both live capture and pcap file reading
- Compatible with BPF filters and dashboard mode

**Export Examples:**
```bash
# Export captured packets
sudo python -m capture.sniffer --interface eth0 --output capture.pcap

# Export alerts to JSON
python -m capture.sniffer --pcap sample.pcap --detect-anomalies --export-alerts alerts.json

# Export with filtering
sudo python -m capture.sniffer --interface eth0 --output web.pcap \
  --export-filter "protocol == TCP and dst_port in [80, 443]"
```

- Alerts displayed in real-time during capture and summarized at end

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

## Documentation

- **[Getting Started](docs/GETTING_STARTED.md)** - First-time user guide
- **[Quick Start](docs/QUICKSTART.md)** - 5-minute setup
- **[How to Run](docs/HOW_TO_RUN.md)** - Complete usage guide
- **[Architecture](docs/ARCHITECTURE.md)** - System design
- **[Contributing](docs/CONTRIBUTING.md)** - Development guide
- **[Changelog](docs/CHANGELOG.md)** - Version history
- **[Project Documents](docs/project/)** - PRD and build notes

## Testing

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=. --cov-report=html
```

## Project Structure

```
network-traffic-analyzer/
├── capture/              # Packet capture and parsing
├── analysis/             # Statistics and anomaly detection
├── dashboard/            # Terminal UI
├── storage/              # Data persistence (future)
├── api/                  # Web API (future)
├── config/               # Configuration files
├── tests/                # Test suite
├── docs/                 # Documentation
│   ├── GETTING_STARTED.md    # Start here!
│   ├── QUICKSTART.md         # 5-minute guide
│   ├── HOW_TO_RUN.md        # Complete usage
│   ├── ARCHITECTURE.md       # Design docs
│   ├── CONTRIBUTING.md       # Dev guide
│   ├── CHANGELOG.md          # Version history
│   └── project/              # PRD and build notes
└── README.md             # This file
```

## Legal & Ethical Use

⚠️ **IMPORTANT**: This tool must only be used on networks you own or have explicit written permission to monitor. Unauthorized network monitoring may be illegal in your jurisdiction.

## License

*To be determined*
