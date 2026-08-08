# Network Traffic Analyzer - Quick Start Guide

**Current Version:** v0.5.0 (Phases 0-4 Complete)

This guide will get you up and running with the Network Traffic Analyzer in under 5 minutes.

## What Can It Do?

✅ **Capture** live network packets or read from `.pcap` files
✅ **Parse** Ethernet, IPv4/IPv6, TCP, UDP, ICMP, DNS, and HTTP headers
✅ **Analyze** traffic with real-time statistics and flow tracking
✅ **Visualize** with a beautiful terminal dashboard showing live metrics
🚧 **Detect** anomalies and suspicious patterns (Phase 5 - in progress)

## Prerequisites

- **Python 3.9 or higher**
- **Git**
- **Root/Administrator privileges** (for live packet capture)
- **Operating System**: Linux (primary), macOS (supported)

## Installation

### 1. Clone the Repository

```bash
cd ~/Desktop/Dev
# If starting fresh, the project is already in Network-traffic/
cd Network-traffic
```

### 2. Create Virtual Environment

```bash
# Create virtual environment
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate  # On macOS/Linux
# OR
venv\Scripts\activate  # On Windows
```

### 3. Install Dependencies

```bash
# Install package with all features
pip install -e ".[dev,terminal]"

# OR install just runtime dependencies
pip install -r requirements.txt
```

**Note:** The `.[terminal]` extra installs `rich` for the dashboard. If you skip it, you can still use all other features.

### 4. Verify Installation

```bash
# Run tests to verify everything is working
pytest

# Should see output like:
# ====== XX passed in X.Xs ======
```

## Quick Demo (No Sudo Required!)

The fastest way to see the analyzer in action:

```bash
# Read the sample pcap file with verbose output
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --verbose

# Or launch the terminal dashboard (most impressive!)
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard
```

## Running the Network Traffic Analyzer

### Mode 1: Terminal Dashboard (Recommended!)

The terminal dashboard provides a beautiful, real-time view of your network traffic:

```bash
# Live dashboard with real network capture (requires sudo)
sudo python -m capture.sniffer --interface en0 --dashboard

# Dashboard with sample pcap (no sudo required)
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard
```

**Dashboard Features:**
- 📊 Real-time packet/byte rates
- 📈 Protocol breakdown (TCP, UDP, ICMP, DNS, etc.)
- 🏆 Top talkers (busiest IPs)
- 🔌 Top ports (most active services)
- 🔗 Active connections with TCP state tracking
- 🎨 Color-coded display for easy reading

Press `Ctrl+C` to exit and see final statistics.

### Mode 2: Verbose Packet View

See each packet as it's captured with detailed information:

```bash
# Verbose mode with sample pcap
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --verbose

# Live verbose capture
sudo python -m capture.sniffer --interface en0 --verbose
```

**Output includes:**
- Timestamp
- Source/Destination IPs and ports
- Protocol (TCP, UDP, ICMP, DNS, HTTP)
- Packet size
- TCP flags (SYN, ACK, FIN, etc.)
- DNS queries/responses
- HTTP methods and hosts

### Mode 3: Statistics Summary

Capture traffic and see aggregate statistics at the end:

```bash
# With stats summary
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --stats

# Live capture with stats
sudo python -m capture.sniffer --interface en0 --stats
# Press Ctrl+C after a while to see the summary
```

### Mode 4: Basic Capture (Minimal Output)

Just capture and show basic statistics:

```bash
# Basic capture from sample file
python -m capture.sniffer --pcap tests/fixtures/sample.pcap

# Basic live capture
sudo python -m capture.sniffer --interface en0
```

**Expected Output:**
```
[INFO] Reading packets from: tests/fixtures/sample.pcap

[INFO] Finished reading pcap file in 0.00 seconds

============================================================
CAPTURE STATISTICS
============================================================
Packets captured:  10
Bytes captured:    594
Duration:          0.00 seconds
Packets/second:    5573.83
Throughput:        2.65 Mbps
============================================================
```

---

## Live Network Capture (Requires Sudo)

#### Step 1: Find Your Network Interface

**On macOS:**
```bash
ifconfig
# Look for active interfaces, commonly:
# - en0 (Wi-Fi)
# - en1 (Ethernet)
```

**On Linux:**
```bash
ip link show
# OR
ifconfig
# Look for active interfaces, commonly:
# - eth0 (Ethernet)
# - wlan0 (Wi-Fi)
```

#### Step 2: Capture Live Traffic

```bash
# Basic live capture (replace en0 with your interface)
sudo python -m capture.sniffer --interface en0

# With verbose output
sudo python -m capture.sniffer --interface en0 --verbose

# Stop capture with Ctrl+C
```

### Option 3: Combine Modes

You can combine flags for maximum insight:

```bash
# Dashboard + stats summary on exit
sudo python -m capture.sniffer --interface en0 --dashboard --stats

# Verbose + stats (lots of output!)
sudo python -m capture.sniffer --interface en0 --verbose --stats

# Filtered dashboard (only HTTP/HTTPS traffic)
sudo python -m capture.sniffer --interface en0 --dashboard --filter "tcp port 80 or tcp port 443"
```

## BPF Filters for Targeted Capture

BPF (Berkeley Packet Filter) allows you to capture only specific traffic:

```bash
# Capture only HTTP traffic (port 80)
sudo python -m capture.sniffer --interface en0 --filter "tcp port 80"

# Capture only HTTPS traffic (port 443)
sudo python -m capture.sniffer --interface en0 --filter "tcp port 443"

# Capture traffic to/from a specific host
sudo python -m capture.sniffer --interface en0 --filter "host 192.168.1.1"

# Capture DNS queries
sudo python -m capture.sniffer --interface en0 --filter "udp port 53"

# Capture HTTP and HTTPS
sudo python -m capture.sniffer --interface en0 --filter "tcp port 80 or tcp port 443"
```

## All Command-Line Options

```bash
python -m capture.sniffer --help
```

### Core Options

| Option | Short | Description | Example |
|--------|-------|-------------|---------|
| `--interface` | `-i` | Network interface to capture from | `-i eth0` |
| `--pcap` | `-p` | Pcap file to read | `-p sample.pcap` |
| `--filter` | `-f` | BPF filter string | `-f "tcp port 80"` |

### Display Options

| Option | Short | Description |
|--------|-------|-------------|
| `--verbose` | `-v` | Print each packet as captured |
| `--stats` | `-s` | Show aggregate statistics at end |
| `--dashboard` | `-d` | Launch terminal dashboard (requires `rich`) |

**Note:** You must provide exactly one of `--interface` or `--pcap`.

## Troubleshooting

### Error: "Packet capture requires root/administrator privileges"

**Solution:** Run with `sudo`:
```bash
sudo python -m capture.sniffer --interface en0
```

### Error: "No module named 'capture'"

**Solution:** Make sure you're in the project root directory and virtual environment is activated:
```bash
# Check you're in the right directory
pwd  # Should show /Users/donut/Desktop/Dev/Network-traffic

# Activate virtual environment
source venv/bin/activate

# Run from project root
python -m capture.sniffer --help
```

### No Packets Being Captured

**Possible causes:**
1. Wrong interface name - verify with `ifconfig` or `ip link show`
2. Interface is down - bring it up first
3. No traffic on that interface - try browsing the web or pinging a host
4. BPF filter is too restrictive - remove filter or use broader filter

### Parsing errors or weird output

**Normal behavior:** Malformed packets are logged (at DEBUG level) and skipped. This doesn't crash the analyzer.

**Solution:** If you see frequent parsing errors:
1. Check if the pcap file is corrupted
2. Verify you're using the correct interface
3. Some protocols aren't supported yet - that's OK!

### Error: "Could not import rich. Install the 'terminal' extra"

**Solution:** Install the terminal dependencies:
```bash
pip install rich
# OR reinstall with extras
pip install -e ".[terminal]"
```

### Dashboard is slow or flickering

**Possible causes:**
1. Very high packet rate - try using a BPF filter
2. Terminal emulator performance - try a different terminal
3. Slow machine - the dashboard updates 4 times per second

## Development

### Run Tests

```bash
# Run all tests
pytest tests/ -v

# Run with coverage report
pytest tests/ -v --cov=capture --cov-report=html

# View coverage report
open htmlcov/index.html  # macOS
# OR
xdg-open htmlcov/index.html  # Linux
```

### Code Quality Checks

```bash
# Format code
black .

# Lint code
ruff check .

# Run pre-commit hooks manually
pre-commit run --all-files
```

### Generate Sample Pcap Files

```bash
python tests/fixtures/create_samples.py
```

## What's Included?

**Current version (v0.5.0) includes:**
- ✅ Live packet capture and pcap file reading
- ✅ Protocol parsing (Ethernet, IP, TCP, UDP, ICMP, DNS, HTTP)
- ✅ Real-time statistics and flow tracking
- ✅ Beautiful terminal dashboard with live metrics
- ✅ BPF filtering for targeted capture
- 🚧 Anomaly detection (Phase 5 - in progress)

**Coming soon:**
- Anomaly detection and alerting
- Web dashboard (optional)
- Export to pcap format
- Advanced filtering and search

## Quick Reference Card

```bash
# No sudo needed - demo with sample file
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard

# Live capture - requires sudo
sudo python -m capture.sniffer --interface <interface> --dashboard

# Add BPF filter
sudo python -m capture.sniffer -i eth0 --filter "tcp port 80" -d

# Verbose packet-by-packet output
sudo python -m capture.sniffer -i eth0 -v

# Stats summary on exit
sudo python -m capture.sniffer -i eth0 -s

# Combine modes
sudo python -m capture.sniffer -i eth0 -d -s -v
```

**Finding your interface:**
```bash
ifconfig          # macOS/Linux - look for en0, eth0, wlan0, etc.
ip link show      # Linux alternative
```

**Stop:** Press `Ctrl+C` for graceful shutdown + final stats

- Check [README.md](README.md) for full documentation
- Check [ARCHITECTURE.md](ARCHITECTURE.md) for design details
- Check [CONTRIBUTING.md](CONTRIBUTING.md) for development workflow
- Review test files in `tests/` for usage examples

## Real-World Usage Examples

### Monitor Your Web Browsing

```bash
# See all HTTP/HTTPS traffic with dashboard
sudo python -m capture.sniffer --interface en0 --dashboard --filter "tcp port 80 or tcp port 443"
```

### Debug DNS Issues

```bash
# Verbose DNS queries
sudo python -m capture.sniffer --interface en0 --verbose --filter "udp port 53"
```

### Find Bandwidth Hogs

```bash
# Dashboard shows top talkers automatically
sudo python -m capture.sniffer --interface en0 --dashboard
# Watch the "Top Talkers" section
```

### Analyze Downloaded Pcap from Wireshark

```bash
# Works with any standard pcap file
python -m capture.sniffer --pcap /path/to/capture.pcap --stats --verbose
```

### Quick Network Health Check

```bash
# Capture for 30 seconds then Ctrl+C
sudo python -m capture.sniffer --interface en0 --stats
# Review packets/second and throughput
```

---

## Need More Help?

⚠️ **IMPORTANT**: Only use this tool on networks you own or have explicit written permission to monitor. Unauthorized network monitoring may be illegal in your jurisdiction.
