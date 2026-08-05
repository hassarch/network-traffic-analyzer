# Network Traffic Analyzer

A production-quality network traffic analyzer that captures live network packets, parses protocol headers, and presents real-time statistics, visualizations, and anomaly alerts.

## Features (Current Status)

- [ ] Phase 0: Project scaffolding ✓ (in progress)
- [ ] Phase 1: Packet capture (MVP)
- [ ] Phase 2: Protocol parsing (Ethernet, IP, TCP, UDP, ICMP, DNS, HTTP)
- [ ] Phase 3: Statistics & aggregation
- [ ] Phase 4: Terminal dashboard
- [ ] Phase 5: Anomaly detection & alerts
- [ ] Phase 6: Web dashboard (optional)
- [ ] Phase 7: Export, filtering, config
- [ ] Phase 8: Production polish

## Requirements

- Python 3.9+
- Root/administrator privileges (required for packet capture)
- Supported platforms: Linux (primary), macOS (stretch goal)

## Installation

```bash
# Clone the repository
git clone <repository-url>
cd network-traffic-analyzer

# Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Install pre-commit hooks (for development)
pre-commit install
```

## Quick Start

*Coming soon after Phase 1*

## Usage

*Coming soon after Phase 1*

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
