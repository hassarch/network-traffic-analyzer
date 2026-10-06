#!/bin/bash

# Network Traffic Analyzer - Demo Dashboard (No Sudo Required)
# This script runs the dashboard with a sample pcap file for testing

echo "🎬 Network Traffic Analyzer - Demo Mode"
echo "========================================"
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

# Check if sample pcap exists
if [[ ! -f "tests/fixtures/sample.pcap" ]]; then
    echo "❌ Error: Sample pcap file not found at tests/fixtures/sample.pcap"
    exit 1
fi

echo "📁 Using sample pcap file: tests/fixtures/sample.pcap"
echo "📊 Dashboard will replay captured traffic"
echo "🛑 Press Ctrl+C to stop"
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# Run the dashboard with sample data (no sudo needed)
python -m capture.sniffer \
    --pcap tests/fixtures/sample.pcap \
    --dashboard \
    --detect-anomalies

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "✅ Demo completed"
