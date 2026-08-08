# Network Traffic Analyzer - Getting Started

**Current Version:** v0.5.0 (Phase 5 in progress)
**Project Location:** `~/Desktop/Dev/Network-traffic`

---

## 🚀 Quick Start (3 Commands)

```bash
cd ~/Desktop/Dev/Network-traffic
source venv/bin/activate
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard
```

You should see a live terminal dashboard with network statistics! Press `Ctrl+C` to exit.

---

## 📚 Documentation Guide

The project includes several documentation files. Here's what each one is for:

### [HOW_TO_RUN.md](HOW_TO_RUN.md) ⭐ **START HERE**
**Complete guide for running the analyzer.**
- 30-second quick start
- Installation steps
- All usage modes explained
- Troubleshooting
- FAQ
- Real-world examples

### [QUICKSTART.md](QUICKSTART.md)
**5-minute setup and demo guide.**
- Fast installation
- Quick demos
- Common commands
- BPF filter examples

### [README.md](README.md)
**Project overview and technical details.**
- Feature status (what's complete, what's not)
- Architecture overview
- Development information
- Full feature list

### [ARCHITECTURE.md](ARCHITECTURE.md)
**Design and implementation details.**
- System architecture
- Data models
- Algorithms used
- Design decisions

### [CONTRIBUTING.md](CONTRIBUTING.md)
**For contributors and developers.**
- Development setup
- Coding standards
- Testing guidelines
- Git workflow

### [CHANGELOG.md](CHANGELOG.md)
**Version history.**
- What changed in each version
- Release notes

---

## 💡 What Can This Tool Do?

### ✅ Current Features (v0.5.0)

1. **Capture Network Traffic**
   - Live capture from network interfaces
   - Read from .pcap files (Wireshark-compatible)

2. **Parse Protocols**
   - Ethernet, IPv4, IPv6
   - TCP (with flags: SYN, ACK, FIN, etc.)
   - UDP, ICMP
   - DNS queries and responses
   - HTTP (plaintext only)

3. **Analyze Traffic**
   - Real-time statistics
   - Protocol breakdown
   - Top talkers (busiest IPs)
   - Top ports (most active services)
   - Active connection tracking with TCP state

4. **Visualize**
   - Beautiful terminal dashboard
   - Live updates (4x per second)
   - Color-coded display
   - Packet-by-packet verbose mode

### 🚧 In Development (Phase 5)

- Anomaly detection (port scans, traffic spikes)
- Alert notifications

### 📅 Planned

- Web dashboard (Phase 6)
- Export to pcap (Phase 7)
- Advanced filtering (Phase 7)

---

## 🎯 Common Use Cases

### 1. Demo the Tool (No Sudo Required)

```bash
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard
```

### 2. Monitor Your Network (Requires Sudo)

```bash
sudo python -m capture.sniffer --interface en0 --dashboard
```

### 3. See Each Packet

```bash
sudo python -m capture.sniffer --interface en0 --verbose
```

### 4. Filter Specific Traffic (e.g., HTTPS)

```bash
sudo python -m capture.sniffer --interface en0 --dashboard --filter "tcp port 443"
```

### 5. Analyze a Pcap File from Wireshark

```bash
python -m capture.sniffer --pcap /path/to/file.pcap --stats --verbose
```

---

## 🔧 Installation Checklist

If you're setting up for the first time:

- [ ] Python 3.9+ installed
- [ ] In the project directory: `~/Desktop/Dev/Network-traffic`
- [ ] Virtual environment created: `python3 -m venv venv`
- [ ] Virtual environment activated: `source venv/bin/activate`
- [ ] Dependencies installed: `pip install -r requirements.txt`
- [ ] Tests pass: `pytest`
- [ ] Know your network interface: `ifconfig` (look for en0, eth0, etc.)

---

## ⚡ Quick Reference

### Find Your Network Interface

```bash
ifconfig  # macOS/Linux
# Look for "en0" (Wi-Fi) or "eth0" (Ethernet)
```

### Activate Virtual Environment

```bash
cd ~/Desktop/Dev/Network-traffic
source venv/bin/activate  # You should see (venv) in your prompt
```

### Run Tests

```bash
pytest  # All tests
pytest -v  # Verbose output
pytest --cov  # With coverage report
```

### Common Commands

```bash
# Help
python -m capture.sniffer --help

# Dashboard demo (no sudo)
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard

# Live capture (needs sudo)
sudo python -m capture.sniffer --interface en0 --dashboard

# Stop capture
# Press Ctrl+C
```

---

## 🐛 Troubleshooting

### "Packet capture requires root privileges"

**Solution:** Add `sudo` before the command:
```bash
sudo python -m capture.sniffer --interface en0 --dashboard
```

### "No module named 'capture'"

**Solution:** Activate the virtual environment:
```bash
source venv/bin/activate
```

### "Could not import rich"

**Solution:** Install the terminal extra:
```bash
pip install rich
```

### No packets showing up

**Check:**
1. Correct interface name? (Run `ifconfig`)
2. Interface active? (Look for "status: active")
3. Generating traffic? (Browse a website, ping something)

---

## 📖 Where to Go Next

1. **First time?** → Read [HOW_TO_RUN.md](HOW_TO_RUN.md)
2. **Want quick demos?** → Read [QUICKSTART.md](QUICKSTART.md)
3. **Want to understand the code?** → Read [ARCHITECTURE.md](ARCHITECTURE.md)
4. **Want to contribute?** → Read [CONTRIBUTING.md](CONTRIBUTING.md)
5. **Stuck?** → Check the troubleshooting section in [HOW_TO_RUN.md](HOW_TO_RUN.md#troubleshooting)

---

## ⚠️ Important Notes

### Security

- ✅ Only use on networks you own
- ✅ Or networks where you have explicit permission
- ❌ Never use on unauthorized networks

### Requirements

- **Sudo required** for live network capture
- **No sudo needed** for reading pcap files
- **macOS/Linux** are primary supported platforms

### Performance

- Tested up to **5,000 packets/second**
- Use BPF filters for high-traffic networks
- Dashboard updates **4 times per second**

---

## 🎓 Learning Resources

### Understanding the Output

**In the dashboard, you'll see:**
- **Total Packets/Bytes:** How much traffic captured
- **Rate:** Current packets and bytes per second
- **Protocol Breakdown:** How much TCP vs UDP vs others
- **Top Talkers:** Which IP addresses are busiest
- **Top Ports:** Which services (80=HTTP, 443=HTTPS, etc.)
- **Active Connections:** Current TCP connections and their state

**TCP States:**
- `SYN_SENT`: Connection starting
- `ESTABLISHED`: Connection active
- `CLOSING`: Connection ending
- `CLOSED`: Connection finished
- `RESET`: Connection forcefully closed

### BPF Filter Syntax

```bash
# Protocol
-f "tcp"          # Only TCP
-f "udp"          # Only UDP

# Port
-f "port 80"      # Port 80 (HTTP)
-f "tcp port 443" # TCP port 443 (HTTPS)

# Host
-f "host 192.168.1.1"  # Specific IP

# Combinations
-f "tcp port 80 or tcp port 443"  # HTTP or HTTPS
-f "host 192.168.1.1 and tcp"     # TCP from/to that host

# Exclude
-f "not port 22"  # Everything except SSH
```

---

## 📞 Getting Help

### Built-in Help

```bash
python -m capture.sniffer --help
```

### Check Test Files

The tests show example usage:
```bash
cat tests/test_sniffer.py      # Capture tests
cat tests/test_parser.py       # Parser tests
cat tests/test_stats.py        # Stats tests
```

### Verify Installation

```bash
# Run all tests
pytest

# Should see something like:
# ====== 85 passed in 2.45s ======
```

---

## 🎉 You're Ready!

Now that you've read this, you should:

1. ✅ Know where the documentation is
2. ✅ Understand what the tool can do
3. ✅ Know how to run basic commands
4. ✅ Know where to get help

**Next step:** Try the dashboard demo:

```bash
cd ~/Desktop/Dev/Network-traffic
source venv/bin/activate
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard
```

Enjoy exploring your network traffic! 🚀

---

**Questions?** Check [HOW_TO_RUN.md](HOW_TO_RUN.md) for detailed instructions and troubleshooting.
