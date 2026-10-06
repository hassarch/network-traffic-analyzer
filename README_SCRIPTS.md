# Quick Start Scripts

## 🚀 Two Easy Ways to Run the Dashboard

### Option 1: Demo Mode (No Sudo Required) ✅
Run with sample traffic data - perfect for testing:

```bash
./run_demo.sh
```

This will:
- Use a pre-captured sample pcap file
- Show you how the dashboard looks
- Display protocol breakdowns, top talkers, and connections
- No root privileges needed!

---

### Option 2: Live Network Traffic (Requires Sudo) 🔴
Capture real-time traffic from your network:

```bash
sudo ./run_dashboard.sh
```

This will:
- Auto-detect your active network interface (WiFi/Ethernet)
- Capture live packets from your network
- Show real-time traffic statistics
- Detect anomalies (port scans, spikes, failed connections)

**Manual interface selection:**
```bash
sudo ./run_dashboard.sh en0    # Specify interface manually
```

---

## 📋 What You'll See

The dashboard displays:
- **Packet & Byte Rates**: Real-time throughput
- **Protocol Breakdown**: TCP, UDP, DNS, HTTP, etc.
- **Top Talkers**: Most active IP addresses
- **Top Ports**: Most used ports with service names
- **Active Connections**: Live flows with TCP states
- **Anomaly Alerts**: Security events detected

---

## 🛑 Stopping the Dashboard

Press `Ctrl+C` to stop. A summary will be displayed automatically.

---

## 🔧 Troubleshooting

**"Virtual environment not activated"**
```bash
source venv/bin/activate
```

**"Permission denied"**
```bash
chmod +x run_dashboard.sh run_demo.sh
```

**"Could not auto-detect interface"**
```bash
# Find your interface:
ifconfig

# Then specify it manually:
sudo ./run_dashboard.sh en0
```

**"No packets showing up"**
- Generate traffic: Open a browser, ping google.com, or curl example.com
- Check you're using the correct interface
- Verify the interface has an IP and is active

---

## 🎯 Advanced Usage

### Capture only HTTP traffic:
```bash
sudo python -m capture.sniffer \
    --interface en0 \
    --dashboard \
    --filter "tcp port 80 or tcp port 443"
```

### Capture from specific host:
```bash
sudo python -m capture.sniffer \
    --interface en0 \
    --dashboard \
    --filter "host 192.168.1.1"
```

### Save to pcap file while viewing:
```bash
sudo python -m capture.sniffer \
    --interface en0 \
    --dashboard \
    --detect-anomalies \
    > capture.pcap 2>&1
```

---

## 📚 More Information

- **Full Documentation**: See [docs/HOW_TO_RUN.md](docs/HOW_TO_RUN.md)
- **Getting Started**: See [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md)
- **Quick Start**: See [docs/QUICKSTART.md](docs/QUICKSTART.md)
