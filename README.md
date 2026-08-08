# Network Traffic Analyzer

A production-quality network traffic analyzer that captures live network packets, parses protocol headers, and presents real-time statistics, visualizations, and anomaly alerts.

## Features (Current Status)

- [x] Phase 0: Project scaffolding
- [x] Phase 1: Packet capture (MVP) — live capture + `.pcap` reading, CLI
- [ ] Phase 2: Protocol parsing (Ethernet, IP, TCP, UDP, ICMP, DNS, HTTP)
- [ ] Phase 3: Statistics & aggregation
- [ ] Phase 4: Terminal dashboard
- [ ] Phase 5: Anomaly detection & alerts
- [ ] Phase 6: Web dashboard (optional)
- [ ] Phase 7: Export, filtering, config
- [ ] Phase 8: Production polish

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

Read packets from the bundled sample capture (no privileges required):

```bash
python -m capture.sniffer --read tests/fixtures/sample.pcap
```

Capture live from an interface (requires root/admin; Ctrl-C to stop):

```bash
sudo python -m capture.sniffer --interface eth0
```

## Usage

```
python -m capture.sniffer (--interface IFACE | --read FILE) [--filter BPF] [--count N]

  -i, --interface IFACE   Capture live from a network interface (needs privileges)
  -r, --read FILE         Read packets from a .pcap file instead of live capture
  -f, --filter BPF        BPF capture filter, e.g. "tcp port 80" (live mode)
  -c, --count N           Stop after N packets (0 = unlimited)
```

Each captured packet is printed with its index, timestamp, length, and a
one-line protocol summary; a running packet/byte total is printed on exit.
`--interface` and `--read` are mutually exclusive. If live capture is attempted
without sufficient privileges, the tool exits with a clear error (exit code 2)
rather than a stack trace.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and workflow.

## Architecture

See [ARCHITECTURE.md](ARCHITECTURE.md) for detailed design documentation.

## Testing

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=. --cov-report=html
```

## Legal & Ethical Use

⚠️ **IMPORTANT**: This tool must only be used on networks you own or have explicit written permission to monitor. Unauthorized network monitoring may be illegal in your jurisdiction.

## License

*To be determined*

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for version history.
