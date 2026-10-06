#!/bin/bash

# Traffic Generator - Run this in another terminal while dashboard is running
# This will generate various types of network traffic to populate the dashboard

echo "🌐 Network Traffic Generator"
echo "============================"
echo ""
echo "This will generate traffic for the dashboard to capture."
echo "Make sure the dashboard is running in another terminal!"
echo ""
echo "Press Ctrl+C to stop"
echo ""

# Function to generate traffic
generate_traffic() {
    echo "🔄 Generating traffic (round $1)..."

    # HTTP requests
    echo "  📡 HTTP requests..."
    curl -s http://example.com > /dev/null 2>&1
    curl -s http://httpbin.org/get > /dev/null 2>&1
    curl -s http://api.github.com > /dev/null 2>&1

    # HTTPS requests
    echo "  🔒 HTTPS requests..."
    curl -s https://www.google.com > /dev/null 2>&1
    curl -s https://www.reddit.com > /dev/null 2>&1
    curl -s https://www.wikipedia.org > /dev/null 2>&1

    # DNS queries
    echo "  🔍 DNS queries..."
    nslookup google.com > /dev/null 2>&1
    nslookup facebook.com > /dev/null 2>&1
    nslookup twitter.com > /dev/null 2>&1
    nslookup amazon.com > /dev/null 2>&1

    # ICMP pings
    echo "  📶 ICMP pings..."
    ping -c 3 8.8.8.8 > /dev/null 2>&1 &
    ping -c 3 1.1.1.1 > /dev/null 2>&1 &

    # Different ports
    echo "  🔌 Testing various ports..."
    nc -z -w 1 google.com 80 > /dev/null 2>&1
    nc -z -w 1 google.com 443 > /dev/null 2>&1
    nc -z -w 1 github.com 22 > /dev/null 2>&1

    echo "  ✅ Round $1 complete"
    echo ""
}

# Continuous traffic generation
round=1
while true; do
    generate_traffic $round
    round=$((round + 1))
    sleep 3
done
