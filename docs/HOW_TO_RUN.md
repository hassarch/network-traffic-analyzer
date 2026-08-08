# How to Run the Network Traffic Analyzer

**Version:** v0.5.0
**Status:** Phases 0-4 Complete, Phase 5 in progress

---

## Table of Contents

1. [Quick Start (30 seconds)](#quick-start-30-seconds)
2. [Installation](#installation)
3. [Basic Usage](#basic-usage)
4. [Advanced Usage](#advanced-usage)
5. [Troubleshooting](#troubleshooting)
6. [FAQ](#faq)

---

## Quick Start (30 seconds)

```bash
# If you're already in the project directory:
cd ~/Desktop/Dev/Network-traffic

# Activate virtual environment
source venv/bin/activate

# Demo the dashboard with sample data (no sudo required!)
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard
```

That's it! You should see a beautiful terminal dashboard with network statistics.

---

## Installation

### First Time Setup

```bash
# 1. Navigate to project
cd ~/Desktop/Dev/Network-traffic

# 2. Create virtual environment
python3 -m venv venv

# 3. Activate it
source venv/bin/activate  # macOS/Linux
# OR
venv\Scripts\activate  # Windows

# 4. Install dependencies
pip install -r requirements.txt
# OR for all features:
pip install -e ".[dev,terminal]"

# 5. Verify it works
pytest
```

### Every Time You Use It

```bash
cd ~/Desktop/Dev/Network-traffic
source venv/bin/activate
```

---

## Basic Usage

### 1. Terminal Dashboard (Recommended!)

The **terminal dashboard** is the most intuitive way to monitor your network:

```bash
# Demo with sample file (no sudo)
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard

# Live capture (requires sudo)
sudo python -m capture.sniffer --interface en0 --dashboard
```

**What you'll see:**
- 📊 Real-time packet and byte rates
- 📈 Protocol breakdown (TCP 60%, UDP 30%, etc.)
- 🏆 Top talkers (which IPs are busiest)
- 🔌 Top ports (which services are most active)
- 🔗 Active TCP connections with state tracking
- 🎨 Color-coded for easy reading

**Controls:**
- `Ctrl+C` to exit
- Final statistics printed on exit

### 2. Verbose Mode (Packet-by-Packet)

See every single packet as it's captured:

```bash
# With sample file
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --verbose

# Live capture
sudo python -m capture.sniffer --interface en0 --verbose
```

**Output includes:**
```
[12:34:56.789] TCP 192.168.1.100:54321 → 93.184.216.34:443 [SYN] 54 bytes
[12:34:56.790] TCP 93.184.216.34:443 → 192.168.1.100:54321 [SYN,ACK] 54 bytes
[12:34:56.791] TCP 192.168.1.100:54321 → 93.184.216.34:443 [ACK] 40 bytes
[12:34:56.800] DNS 192.168.1.100:53245 → 8.8.8.8:53 Query: example.com
```

### 3. Statistics Summary

Capture traffic and see aggregate stats at the end:

```bash
# With stats flag
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --stats

# Live capture - let it run, then Ctrl+C
sudo python -m capture.sniffer --interface en0 --stats
```

**Output:**
```
============================================================
CAPTURE STATISTICS
============================================================
Packets captured:  1,523
Bytes captured:    1,234,567
Duration:          30.5 seconds
Packets/second:    49.93
Throughput:        0.32 Mbps

Protocol Breakdown:
  TCP:             950 packets (62.4%)
  UDP:             420 packets (27.6%)
  ICMP:            153 packets (10.0%)

Top Talkers:
  192.168.1.100    500,123 bytes
  93.184.216.34    400,567 bytes
  8.8.8.8          120,345 bytes
============================================================
```

### 4. Basic Capture (Minimal Output)

Just capture and show basic counters:

```bash
python -m capture.sniffer --pcap tests/fixtures/sample.pcap
```

---

## Advanced Usage

### Finding Your Network Interface

**macOS:**
```bash
ifconfig
# Common interfaces:
# - en0: Wi-Fi
# - en1: Ethernet
# Look for "status: active"
```

**Linux:**
```bash
ip link show
# OR
ifconfig
# Common interfaces:
# - eth0: Ethernet
# - wlan0: Wi-Fi
# Look for "state UP"
```

### Using BPF Filters

BPF (Berkeley Packet Filter) lets you capture only specific traffic:

```bash
# Only HTTP traffic
sudo python -m capture.sniffer -i en0 -f "tcp port 80"

# Only HTTPS traffic
sudo python -m capture.sniffer -i en0 -f "tcp port 443"

# HTTP and HTTPS
sudo python -m capture.sniffer -i en0 -f "tcp port 80 or tcp port 443"

# Traffic to/from specific host
sudo python -m capture.sniffer -i en0 -f "host 192.168.1.1"

# DNS queries
sudo python -m capture.sniffer -i en0 -f "udp port 53"

# Traffic on specific subnet
sudo python -m capture.sniffer -i en0 -f "net 192.168.1.0/24"

# Exclude traffic (not to port 22)
sudo python -m capture.sniffer -i en0 -f "not tcp port 22"
```

### Combining Modes

Stack multiple flags for maximum insight:

```bash
# Dashboard + stats summary on exit
sudo python -m capture.sniffer -i en0 --dashboard --stats

# Dashboard with BPF filter
sudo python -m capture.sniffer -i en0 -d -f "tcp port 443"

# Verbose + stats (warning: lots of output!)
sudo python -m capture.sniffer -i en0 --verbose --stats
```

### Working with Pcap Files

```bash
# Analyze any pcap file (e.g., from Wireshark)
python -m capture.sniffer --pcap /path/to/capture.pcap --dashboard

# With filter applied to reading
python -m capture.sniffer --pcap /path/to/capture.pcap --stats

# Verbose analysis
python -m capture.sniffer --pcap /path/to/capture.pcap --verbose
```

---

## Troubleshooting

### "Packet capture requires root/administrator privileges"

**Cause:** Live packet capture needs elevated permissions.

**Solution:**
```bash
sudo python -m capture.sniffer --interface en0
```

**Note:** Reading pcap files does NOT require sudo.

### "No module named 'capture'"

**Cause:** Not running from project root or venv not activated.

**Solution:**
```bash
# Make sure you're in the right place
cd ~/Desktop/Dev/Network-traffic

# Activate virtual environment
source venv/bin/activate

# Verify
pwd  # Should show: /Users/donut/Desktop/Dev/Network-traffic
```

### "Could not import rich. Install the 'terminal' extra"

**Cause:** Dashboard requires the `rich` library.

**Solution:**
```bash
pip install rich
# OR
pip install -e ".[terminal]"
```

### No Packets Being Captured

**Possible causes:**

1. **Wrong interface name**
   ```bash
   # Verify interface name
   ifconfig  # macOS/Linux
   ```

2. **Interface is down**
   ```bash
   # Check interface status
   ifconfig en0
   # Should show "status: active"
   ```

3. **No traffic**
   - Try browsing a website
   - Try: `ping google.com`

4. **Filter too restrictive**
   ```bash
   # Try without filter first
   sudo python -m capture.sniffer -i en0 -d
   ```

### Dashboard is Slow or Flickering

**Causes & Solutions:**

1. **High packet rate**
   - Use a BPF filter to reduce traffic
   - Example: `-f "tcp port 443"`

2. **Terminal performance**
   - Try a different terminal (iTerm2, Alacritty, etc.)

3. **System load**
   - Close other applications
   - The dashboard updates 4 times per second

### Permission Denied: /dev/bpf0 (macOS)

**Cause:** Scapy needs BPF access on macOS.

**Solution:**
```bash
sudo python -m capture.sniffer --interface en0
```

This is normal on macOS and is why `sudo` is required.

---

## FAQ

### Do I always need sudo?

**No.** Only for live network capture. Reading pcap files doesn't require sudo:

```bash
# NO sudo needed
python -m capture.sniffer --pcap sample.pcap --dashboard

# YES sudo needed
sudo python -m capture.sniffer --interface en0 --dashboard
```

### Can I capture on multiple interfaces?

**Not yet.** Currently supports one interface at a time. Planned for future release.

### Can I save captures to a pcap file?

**Phase 7 feature (not yet implemented).** Currently, the tool only reads and analyzes; it doesn't write pcap files. This is planned for Phase 7.

### What protocols are supported?

**Fully supported:**
- Ethernet
- IPv4 and IPv6
- TCP (with flag decoding)
- UDP
- ICMP
- DNS (queries and responses)
- HTTP (plaintext only - method and Host header)

**Not yet supported:**
- HTTPS/TLS (encrypted payload)
- QUIC
- SCTP
- GRE/VXLAN

### How do I stop a capture?

Press `Ctrl+C` for graceful shutdown. Statistics will be printed automatically.

### Can I use this on Windows?

**Partial support.** The core capture and parsing work, but:
- You'll need Npcap instead of libpcap
- Some features may behave differently
- Linux/macOS are the primary supported platforms

### Is it safe to use on production networks?

**Use with caution.** This is a learning/portfolio tool. For production environments:
- Use established tools (Wireshark, tcpdump, etc.)
- This tool is designed for networks you own
- Not hardened for production security requirements

### How much traffic can it handle?

**Tested up to 5,000 packets/second** on typical hardware. Beyond that:
- Use BPF filters to reduce load
- Consider using tcpdump to capture, then analyze the pcap file
- Some packet loss may occur at very high rates

---

## Real-World Examples

### Example 1: Monitor Your Web Browsing

```bash
# Watch HTTP/HTTPS traffic live
sudo python -m capture.sniffer -i en0 -d -f "tcp port 80 or tcp port 443"

# Open a web browser and visit a few sites
# Watch the dashboard update in real-time!
```

### Example 2: Debug DNS Issues

```bash
# Verbose DNS queries
sudo python -m capture.sniffer -i en0 -v -f "udp port 53"

# Try resolving a domain
# nslookup example.com

# You'll see the DNS query and response!
```

### Example 3: Find Bandwidth Hogs

```bash
# Launch dashboard
sudo python -m capture.sniffer -i en0 -d

# Let it run for a minute
# Check "Top Talkers" section
# Identify which IPs are using the most bandwidth
```

### Example 4: Analyze a Wireshark Capture

```bash
# Download or obtain a pcap file
# Run the analyzer
python -m capture.sniffer --pcap suspicious.pcap --stats --verbose

# Review the output for unusual patterns
```

### Example 5: Quick Network Health Check

```bash
# Capture for 30 seconds
sudo python -m capture.sniffer -i en0 -s

# Wait 30 seconds, then Ctrl+C
# Review the statistics:
# - Packets/second should be reasonable (< 1000 for home networks)
# - Check for unexpected protocols
# - Look for unusual IPs in top talkers
```

---

## Next Steps

- **Full documentation:** [README.md](README.md)
- **Development guide:** [CONTRIBUTING.md](CONTRIBUTING.md)
- **Architecture details:** [ARCHITECTURE.md](ARCHITECTURE.md)
- **Version history:** [CHANGELOG.md](CHANGELOG.md)
- **Quick reference:** [QUICKSTART.md](QUICKSTART.md)

---

## Security & Legal Notice

⚠️ **IMPORTANT:** This tool is for educational and legitimate network monitoring purposes only.

- ✅ Use on networks you own
- ✅ Use on networks where you have explicit written permission
- ❌ Do NOT use on networks you don't own without permission
- ❌ Unauthorized network monitoring may be illegal in your jurisdiction

The authors assume no liability for misuse of this tool.

---

## Need More Help?

```bash
# Built-in help
python -m capture.sniffer --help

# Run tests to verify installation
pytest

# Check project structure
tree -L 2  # or: ls -R
```

**Still stuck?** Check the issues in the repository or review the test files for usage examples.
