#!/bin/bash

# Network Traffic Analyzer - Live Dashboard Launcher
# This script automatically detects your active network interface and starts the dashboard

echo "🚀 Network Traffic Analyzer - Live Dashboard"
echo "============================================"
echo ""

# Check if virtual environment is activated
if [[ -z "$VIRTUAL_ENV" ]]; then
    echo "⚠️  Virtual environment not activated!"
    echo "Attempting to activate venv..."
    if [[ -f "venv/bin/activate" ]]; then
        source venv/bin/activate
        echo "✅ Virtual environment activated"
    else
        echo "❌ Error: venv/bin/activate not found"
        echo "Please run: python3 -m venv venv && source venv/bin/activate && pip install -e '.[terminal]'"
        exit 1
    fi
fi

# Check if running with sudo
if [[ $EUID -ne 0 ]]; then
    echo "❌ This script requires root privileges for live packet capture"
    echo ""
    echo "Please run with sudo:"
    echo "  sudo ./run_dashboard.sh"
    echo ""
    echo "Or run without sudo using a sample pcap file:"
    echo "  ./run_dashboard.sh --demo"
    exit 1
fi

# Demo mode with sample pcap (no sudo required)
if [[ "$1" == "--demo" ]]; then
    echo "🎬 Running in DEMO mode with sample pcap file..."
    python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard
    exit 0
fi

# Check if interface was manually specified first
if [[ -n "$1" ]]; then
    INTERFACE=$1
    echo "🔍 Using manually specified interface..."
    echo "📡 Interface: $INTERFACE"
else
    # Auto-detect active network interface on macOS
    echo "🔍 Detecting active network interface..."
    echo ""

    # Try to find the active interface with an IP address and status active
    INTERFACE=$(ifconfig | grep -B 1 "status: active" | grep "^[a-z]" | head -1 | cut -d: -f1)

    if [[ -z "$INTERFACE" ]]; then
        # Fallback: find interface with an inet address (excluding loopback)
        INTERFACE=$(ifconfig | grep -B 1 "inet " | grep -v "lo0" | grep "^[a-z]" | head -1 | cut -d: -f1)
    fi

    if [[ -z "$INTERFACE" ]]; then
        echo "❌ Could not auto-detect network interface"
        echo ""
        echo "Available interfaces:"
        ifconfig | grep "^[a-z]" | cut -d: -f1
        echo ""
        echo "Please specify manually:"
        echo "  sudo ./run_dashboard.sh en0"
        exit 1
    fi

    echo "📡 Auto-detected interface: $INTERFACE"
fi

# Show interface details
echo ""
echo "Interface details:"
ifconfig $INTERFACE | grep "inet " | head -1
echo ""

# Check if interface exists
if ! ifconfig $INTERFACE &> /dev/null; then
    echo "❌ Error: Interface '$INTERFACE' not found"
    echo ""
    echo "Available interfaces:"
    ifconfig | grep "^[a-z]" | cut -d: -f1
    exit 1
fi

echo "🎯 Starting live capture with dashboard..."
echo "📊 Dashboard will update in real-time"
echo "🛑 Press Ctrl+C to stop"
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# Start the dashboard with anomaly detection
python -m capture.sniffer \
    --interface $INTERFACE \
    --dashboard \
    --detect-anomalies

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "✅ Capture stopped"
