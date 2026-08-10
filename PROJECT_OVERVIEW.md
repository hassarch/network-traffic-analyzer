# Network Traffic Analyzer - Project Overview

**Version:** v0.5.0
**Status:** Phase 5 in progress (Phases 0-4 complete)
**Location:** `~/Desktop/Dev/Network-traffic`

---

## 📁 Project Structure

```
network-traffic-analyzer/
├── capture/                 # Packet capture and parsing
│   ├── sniffer.py          # Capture engine (live + pcap)
│   ├── parser.py           # Protocol parser
│   └── __main__.py         # CLI entry point
├── analysis/                # Statistics and anomaly detection
│   ├── stats.py            # Statistics engine
│   └── config.py           # Config loader
├── dashboard/               # User interfaces
│   └── terminal_ui.py      # Terminal dashboard (rich)
├── storage/                 # Data persistence (future)
├── api/                     # Web API (future)
├── config/                  # Configuration
│   └── config.yaml         # Main config file
├── tests/                   # Test suite
│   ├── fixtures/           # Test data and pcaps
│   ├── test_sniffer.py     # Capture tests
│   ├── test_parser.py      # Parser tests
│   ├── test_stats.py       # Stats tests
│   └── test_terminal_ui.py # Dashboard tests
├── docs/                    # All documentation
│   ├── README.md           # Documentation index
│   ├── GETTING_STARTED.md  # User entry point
│   ├── QUICKSTART.md       # 5-minute guide
│   ├── HOW_TO_RUN.md       # Complete usage guide
│   ├── ARCHITECTURE.md     # System design
│   ├── CONTRIBUTING.md     # Developer guide
│   ├── CHANGELOG.md        # Version history
│   └── project/            # Project documents
│       ├── PRD.md          # Product requirements
│       └── build-prompt.md # Build instructions
├── README.md                # Main project readme
├── requirements.txt         # Python dependencies
└── pyproject.toml          # Project metadata
```

---

## 🚀 Quick Start

### For First-Time Users

```bash
cd ~/Desktop/Dev/Network-traffic
source venv/bin/activate
python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard
```

**Read:** [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md)

### For Developers

```bash
cd ~/Desktop/Dev/Network-traffic
source venv/bin/activate
pytest  # Run tests
```

**Read:** [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md)

---

## 📚 Documentation Guide

### User Documentation (in docs/)

1. **[GETTING_STARTED.md](docs/GETTING_STARTED.md)** ⭐ **START HERE**
   - What the tool does
   - Which docs to read when
   - Quick reference
   - Installation checklist

2. **[QUICKSTART.md](docs/QUICKSTART.md)** ⚡ **5 MINUTES**
   - Fast setup
   - Demo commands
   - Common use cases

3. **[HOW_TO_RUN.md](docs/HOW_TO_RUN.md)** 📖 **COMPLETE**
   - All usage modes
   - Troubleshooting
   - FAQ
   - Examples

### Developer Documentation (in docs/)

4. **[ARCHITECTURE.md](docs/ARCHITECTURE.md)** 🏗️
   - System design
   - Data models
   - Algorithms

5. **[CONTRIBUTING.md](docs/CONTRIBUTING.md)** 🤝
   - Setup guide
   - Code standards
   - Testing

### Reference (in docs/)

6. **[CHANGELOG.md](docs/CHANGELOG.md)** 📝
   - Version history
   - What's new

### Project Docs (in docs/project/)

7. **[PRD.md](docs/project/PRD.md)** 📋
   - Requirements
   - Features

8. **[build-prompt.md](docs/project/build-prompt.md)** 🛠️
   - Build plan

---

## ✅ Current Status (v0.5.0)

### Phases Complete

- ✅ **Phase 0:** Project scaffolding
- ✅ **Phase 1:** Packet capture (live + pcap)
- ✅ **Phase 2:** Protocol parsing (Ethernet, IP, TCP, UDP, ICMP, DNS, HTTP)
- ✅ **Phase 3:** Statistics & aggregation
- ✅ **Phase 4:** Terminal dashboard
- 🚧 **Phase 5:** Anomaly detection (in progress)

### Not Started

- ⏳ **Phase 6:** Web dashboard (optional)
- ⏳ **Phase 7:** Export, filtering, config
- ⏳ **Phase 8:** Production polish

---

## 🎯 Key Features

### Capture
- Live network capture from interfaces
- Read from .pcap files
- BPF filter support
- Privilege checking
- Signal handling

### Parse
- Ethernet, IPv4, IPv6
- TCP (with flags), UDP, ICMP
- DNS queries/responses
- HTTP (plaintext)
- Malformed packet handling

### Analyze
- Real-time statistics
- Protocol breakdown
- Top talkers
- Top ports
- Flow tracking (TCP state machine)
- Packets/bytes per second

### Visualize
- Terminal dashboard (rich)
- Live updates (4x/second)
- Color-coded display
- Verbose packet-by-packet mode
- Statistics summary

---

## 🛠️ Development Info

### Tech Stack
- **Language:** Python 3.9+
- **Capture:** Scapy
- **Terminal UI:** Rich
- **Web (future):** FastAPI
- **Testing:** pytest
- **Linting:** ruff, black
- **Type checking:** mypy

### Code Quality
- Type hints throughout
- Comprehensive docstrings
- 85+ tests
- Pre-commit hooks
- PEP 8 compliant

### Test Coverage
- capture/sniffer.py: 73%
- capture/parser.py: 95%
- analysis/stats.py: 92%
- dashboard/terminal_ui.py: 88%

---

## 📊 Git History

```
* f66212a (HEAD -> main) docs: add README_FOR_USER summary guide
* fe5d917 docs: add comprehensive HOW_TO_RUN guide
* 4ce9c0f docs: complete comprehensive QUICKSTART guide
* f0a393d (tag: v0.5.0) Merge branch 'phase-4-dashboard'
* 5195d29 feat: add real-time terminal dashboard (Phase 4)
* bc59e9a (tag: v0.4.0) Merge branch 'phase-3-stats'
* 60797f8 feat: add statistics & aggregation engine (Phase 3)
* 3fd1596 (tag: v0.3.0) Merge branch 'phase-2-parsing'
* 8141547 feat: add protocol parsing layer (Phase 2)
* ef596af (tag: v0.2.0) docs: update changelog for v0.2.0
* ca96058 feat: implement packet capture engine (Phase 1)
* 4f6ca5b (tag: v0.1.0) fix: ruff compliance
* 0a7c51b chore: initial project scaffolding
```

---

## 🔗 Quick Links

| What | Where |
|------|-------|
| **Run the tool** | `python -m capture.sniffer --help` |
| **Run tests** | `pytest` |
| **View coverage** | `pytest --cov=. --cov-report=html` |
| **Format code** | `black .` |
| **Lint code** | `ruff check .` |
| **Main README** | [README.md](README.md) |
| **Docs index** | [docs/README.md](docs/README.md) |
| **Getting started** | [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) |

---

## 🎓 Learning Path

### New User
1. Read [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md)
2. Try demo: `python -m capture.sniffer --pcap tests/fixtures/sample.pcap --dashboard`
3. Read [docs/QUICKSTART.md](docs/QUICKSTART.md)
4. Try live capture: `sudo python -m capture.sniffer --interface en0 --dashboard`

### Developer
1. Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
2. Read [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md)
3. Run tests: `pytest`
4. Pick an issue or feature to work on

### Contributor
1. Read [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md)
2. Set up pre-commit: `pre-commit install`
3. Create feature branch
4. Write tests
5. Submit PR

---

## ⚠️ Important Notes

### Security
- Use only on networks you own
- Or with explicit permission
- Root/sudo required for live capture
- No sudo for pcap files

### Performance
- Handles 1,000-5,000 packets/sec
- Use BPF filters for high traffic
- Dashboard updates 4x per second

### Compatibility
- Primary: Linux, macOS
- Partial: Windows (with Npcap)

---

## 📞 Getting Help

### Documentation
- Check [docs/HOW_TO_RUN.md](docs/HOW_TO_RUN.md) for troubleshooting
- See [docs/QUICKSTART.md](docs/QUICKSTART.md) for quick commands
- Read [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) for overview

### Tests
- Look at test files for usage examples
- Run tests to verify installation

### Built-in Help
```bash
python -m capture.sniffer --help
```

---

**Last Updated:** 2026-08-10
**Project Location:** `~/Desktop/Dev/Network-traffic`
**Current Branch:** `main`
**Latest Tag:** `v0.5.0`
