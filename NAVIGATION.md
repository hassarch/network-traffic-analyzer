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
| **See what changed** | [docs/CHANGELOG.md](docs/CHANGELOG.md) |
| **Understand the build** | [docs/project/build-prompt.md](docs/project/build-prompt.md) |

### ...Troubleshoot

1. **Check:** [docs/HOW_TO_RUN.md#troubleshooting](docs/HOW_TO_RUN.md#troubleshooting)
2. **Run tests:** `pytest`
3. **Check installation:** `python -m capture.sniffer --help`

---

## 📂 File Structure

```
network-traffic-analyzer/
├── README.md                       # Project overview
├── PROJECT_OVERVIEW.md             # Complete project info
├── NAVIGATION.md                   # This file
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
│   ├── CHANGELOG.md                # Version history
│   └── project/                    # Project docs
│       ├── PRD.md                  # Requirements
│       └── build-prompt.md         # Build plan
│
├── capture/                        # Packet capture
│   ├── sniffer.py                  # Capture engine
│   ├── parser.py                   # Protocol parser
│   └── __main__.py                 # CLI entry
│
├── analysis/                       # Analytics
│   ├── stats.py                    # Statistics
│   └── config.py                   # Config loader
│
├── dashboard/                      # UI
│   └── terminal_ui.py              # Terminal dashboard
│
├── storage/                        # Persistence (future)
├── api/                            # Web API (future)
├── config/                         # Configuration
│   └── config.yaml                 # Main config
│
└── tests/                          # Test suite
    ├── fixtures/                   # Test data
    ├── test_sniffer.py
    ├── test_parser.py
    ├── test_stats.py
    └── test_terminal_ui.py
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
3. [docs/CHANGELOG.md](docs/CHANGELOG.md) - What changed

### Reference

- [PROJECT_OVERVIEW.md](PROJECT_OVERVIEW.md) - Complete project info
- [docs/project/PRD.md](docs/project/PRD.md) - Product requirements
- [docs/project/build-prompt.md](docs/project/build-prompt.md) - Build instructions
- [docs/README.md](docs/README.md) - Documentation index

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
**Current Version:** v0.5.0
**Last Updated:** 2026-08-10
