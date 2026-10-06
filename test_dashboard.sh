#!/bin/bash

# Quick Dashboard Test - Shows you the dashboard immediately

echo "🧪 Testing Dashboard with Sample Data"
echo "======================================"
echo ""

cd /Users/donut/Desktop/Dev/Network-traffic

# Activate virtual environment
if [[ -z "$VIRTUAL_ENV" ]]; then
    source venv/bin/activate
fi

echo "📊 Running dashboard with verbose output to see packets..."
echo "Press Ctrl+C after a few seconds"
echo ""

# Run with verbose to see actual packets being processed
python -m capture.sniffer \
    --pcap tests/fixtures/sample.pcap \
    --verbose

echo ""
echo "════════════════════════════════════"
echo ""
echo "Did you see packets printed above?"
echo ""
echo "If YES: The tool works! Now try live capture:"
echo "  sudo ./run_dashboard.sh en0"
echo ""
echo "If NO: There might be an issue with the installation"
