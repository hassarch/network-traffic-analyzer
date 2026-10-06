# 🔧 Dashboard Troubleshooting Guide

## Problem: Dashboard Shows Empty (0 packets)

### **Solution 1: Generate Traffic While Dashboard Runs**

The dashboard shows LIVE traffic. If there's no network activity, it will be empty.

**Step 1:** Start the dashboard in one terminal:
```bash
sudo ./run_dashboard.sh en0
```

**Step 2:** In a **NEW terminal window**, generate traffic:
```bash
cd ~/Desktop/Dev/Network-traffic
./generate_traffic.sh
```

You should now see packets flowing in the dashboard! 🎉

---

### **Solution 2: Test with Sample Data First**

```bash
./test_dashboard.sh
```

This will show you if the tool is working by displaying packets from the sample file.

---

### **Solution 3: Check Your Interface**

```bash
# Find which interface has an IP address:
ifconfig | grep -A 4 "^en"

# Look for lines with "inet" - that's your active interface
# Usually en0 (WiFi) or en5 (Ethernet)

# Then run:
sudo ./run_dashboard.sh en0  # or en5
```

---

## Common Issues

### **Issue: "Permission denied"**
**Fix:**
```bash
sudo ./run_dashboard.sh en0
```
Live capture REQUIRES sudo!

---

### **Issue: "No packets captured"**
**Causes:**
1. **No network activity** - Generate traffic (see Solution 1)
2. **Wrong interface** - Check with `ifconfig` (see Solution 3)
3. **Firewall blocking** - Temporarily disable firewall
4. **BPF filter too restrictive** - Remove filters first

**Fix:**
```bash
# Open a browser and visit websites
# Or generate traffic:
ping google.com          # In another terminal
curl https://example.com
```

---

### **Issue: Dashboard flashes and exits immediately**
**Cause:** Sample pcap file is too small (only 10 packets)

**Fix:** Use live capture instead:
```bash
sudo ./run_dashboard.sh en0
```

---

### **Issue: "Virtual environment not found"**
**Fix:**
```bash
python3 -m venv venv
source venv/bin/activate
pip install -e ".[terminal]"
```

---

## Testing Checklist

- [ ] Virtual environment activated: `source venv/bin/activate`
- [ ] Dependencies installed: `pip install -e ".[terminal]"`
- [ ] Running with sudo: `sudo ./run_dashboard.sh en0`
- [ ] Correct interface: `ifconfig en0` shows an IP
- [ ] Generating traffic: Open browser or run `./generate_traffic.sh`
- [ ] No firewall blocking packet capture

---

## Quick Commands Reference

```bash
# Test if tool works (no sudo):
./test_dashboard.sh

# Run live dashboard (requires sudo):
sudo ./run_dashboard.sh en0

# Generate traffic (in another terminal):
./generate_traffic.sh

# Check your interface:
ifconfig en0 | grep inet

# Find default interface:
route -n get default | grep interface
```

---

## Still Not Working?

Try this minimal test:
```bash
# Activate venv
source venv/bin/activate

# Test packet capture (no dashboard):
sudo python -m capture.sniffer --interface en0 --verbose

# Open browser or run 'ping google.com' in another terminal
# You should see packets printed to console
```

If packets appear with `--verbose`, the capture works and it's just a dashboard display issue.

---

## The Secret: You NEED Active Traffic!

**The dashboard shows LIVE traffic as it happens.**

Think of it like a speedometer in a parked car - it shows 0 until you drive!

**Make your network "drive":**
- Open a web browser and visit websites
- Stream music or video
- Download a file
- Run the traffic generator: `./generate_traffic.sh`

The dashboard will populate immediately! 🚀
