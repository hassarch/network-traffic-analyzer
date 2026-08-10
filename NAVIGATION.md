# Project Navigation Guide

**Quick links to find everything in the Network Traffic Analyzer project.**

---

## 🎯 I Want To...

### ...Get Started

| Task | Document |
|------|----------|
| **First time using the tool** | [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) |
| **5-minute quick setup** | [docs/QUICKSTART.md](docs/QUICKSTART.md) |
| **See all usage options** | [docs/HOW_TO_RUN.md](docs/HOW_TO_RUN.md) |
| **Understand project structure** | [PROJECT_OVERVIEW.md](PROJECT_OVERVIEW.md) |

### ...Run the Tool

```bash
# Demo with sample data (no sudo)
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard

# Live capture (requires sudo)
sudo python -m capture.sniffer --interface en0 --dashboard

# Get help
python -m capture.sniffer --help
```

**More details:** [docs/HOW_TO_RUN.md](docs/HOW_TO_RUN.md)

### ...Develop

| Task | Document |
|------|----------|
| **Understand the architecture** | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| **Set up development environment** | [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) |
| **See what changed** | [CHANGELOG.md](CHANGELOG.md) |
| **View release notes** | [docs/releases/](docs/releases/) |
| **Phase implementation details** | [docs/phase-summaries/](docs/phase-summaries/) |

### ...Troubleshoot

1. **Check:** [docs/HOW_TO_RUN.md#troubleshooting](docs/HOW_TO_RUN.md#troubleshooting)
2. **Run tests:** `pytest`
3. **Check installation:** `python -m capture.sniffer --help`

---

## 📂 File Structure

```
network-traffic-analyzer/
├── README.md                       # Project overview & quick start
├── CHANGELOG.md                    # Complete version history
├── PROJECT_OVERVIEW.md             # Complete project info
├── NAVIGATION.md                   # This file - navigation guide
├── requirements.txt                # Dependencies
├── pyproject.toml                  # Project config
│
├── docs/                           # All documentation
│   ├── README.md                   # Documentation index
│   ├── GETTING_STARTED.md          # Start here!
│   ├── QUICKSTART.md               # 5-minute guide
│   ├── HOW_TO_RUN.md               # Complete usage
│   ├── ARCHITECTURE.md             # System design
│   ├── CONTRIBUTING.md             # Developer guide
│   ├── PROJECT_STATUS.md           # Current status
│   ├── COMPLETION_SUMMARY.md       # Milestones achieved
│   ├── FINAL_STATUS.md             # Project completion
│   │
│   ├── releases/                   # Release notes
│   │   ├── README.md               # Release index
│   │   └── RELEASE_v0.7.0.md       # v0.7.0 details
│   │
│   └── phase-summaries/            # Implementation summaries
│       ├── README.md               # Phase index
│       ├── PHASE_5_SUMMARY.md      # Phase 5 details
│       ├── PHASE_7_PLAN.md         # Phase 7 plan
│       ├── PHASE_7_SPRINT_3_SUMMARY.md
│       └── PHASE_7_COMPLETE_SUMMARY.md
│
├── capture/                        # Packet capture
│   ├── sniffer.py                  # Capture engine & CLI
│   ├── parser.py                   # Protocol parser
│   └── __main__.py                 # CLI entry
│
├── analysis/                       # Analytics & detection
│   ├── stats.py                    # Traffic statistics
│   ├── anomaly_detector.py         # Anomaly detection
│   ├── alert_exporter.py           # Alert export
│   ├── filter_engine.py            # Filtering engine
│   └── config.py                   # Config loader
│
├── storage/                        # Data export
│   └── pcap_writer.py              # Pcap file export
│
├── dashboard/                      # UI
│   └── terminal_ui.py              # Terminal dashboard
│
├── config/                         # Configuration
│   └── config.yaml                 # Main config
│
└── tests/                          # Test suite (213 tests)
    ├── fixtures/                   # Test data
    ├── test_sniffer.py
    ├── test_parser.py
    ├── test_stats.py
    ├── test_terminal_ui.py
    ├── test_anomaly_detector.py
    ├── test_pcap_writer.py
    ├── test_alert_exporter.py
    └── test_filter_engine.py
```

---

## 📚 Documentation Map

### For New Users

1. [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) - Overview and which docs to read
2. [docs/QUICKSTART.md](docs/QUICKSTART.md) - 5-minute setup
3. [docs/HOW_TO_RUN.md](docs/HOW_TO_RUN.md) - Complete usage guide

### For Developers

1. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) - System design
2. [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) - Development workflow
3. [CHANGELOG.md](CHANGELOG.md) - Version history

### Reference

- [PROJECT_OVERVIEW.md](PROJECT_OVERVIEW.md) - Complete project info
- [docs/README.md](docs/README.md) - Documentation index
- [docs/PROJECT_ORGANIZATION.md](docs/PROJECT_ORGANIZATION.md) - Organization guide
- [docs/releases/](docs/releases/) - Release notes
- [docs/phase-summaries/](docs/phase-summaries/) - Implementation summaries

---

## 🔧 Common Tasks

### Installation
```bash
cd ~/Desktop/Dev/Network-traffic
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Running
```bash
# Demo
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard

# Live
sudo python -m capture.sniffer --interface en0 --dashboard
```

### Testing
```bash
pytest                    # Run all tests
pytest -v                 # Verbose
pytest --cov              # With coverage
```

### Development
```bash
black .                   # Format
ruff check .              # Lint
pytest                    # Test
```

---

## 🎓 Learning Paths

### Path 1: User (5 minutes)
1. Read [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md)
2. Run demo: `python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard`
3. Done!

### Path 2: Power User (15 minutes)
1. Read [docs/QUICKSTART.md](docs/QUICKSTART.md)
2. Find your interface: `ifconfig`
3. Run live: `sudo python -m capture.sniffer --interface en0 --dashboard`
4. Read [docs/HOW_TO_RUN.md](docs/HOW_TO_RUN.md) for advanced usage

### Path 3: Developer (30 minutes)
1. Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
2. Read [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md)
3. Run tests: `pytest`
4. Explore code in capture/, analysis/, dashboard/

---

## 📖 Quick Reference

### Commands
```bash
# Help
python -m capture.sniffer --help

# Demo
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard

# Live
sudo python -m capture.sniffer --interface en0 --dashboard

# Verbose
sudo python -m capture.sniffer --interface en0 --verbose

# With filter
sudo python -m capture.sniffer -i en0 -f "tcp port 443" -d

# Find interface
ifconfig  # Look for en0, eth0, etc.
```

### Files to Edit

| What | Where |
|------|-------|
| **Config** | config/config.yaml |
| **Capture logic** | capture/sniffer.py, capture/parser.py |
| **Analytics** | analysis/stats.py |
| **Dashboard** | dashboard/terminal_ui.py |
| **Tests** | tests/*.py |
| **Docs** | docs/*.md |

---

## 🚀 Getting Help

1. **Read docs:** Check [docs/HOW_TO_RUN.md](docs/HOW_TO_RUN.md)
2. **Run tests:** `pytest` to verify installation
3. **Check built-in help:** `python -m capture.sniffer --help`
4. **Look at examples:** Read test files in tests/
5. **Check troubleshooting:** [docs/HOW_TO_RUN.md#troubleshooting](docs/HOW_TO_RUN.md#troubleshooting)

---

**Project Location:** `~/Desktop/Dev/Network-traffic`
**Current Version:** v0.7.0
**Last Updated:** 2026-08-11
