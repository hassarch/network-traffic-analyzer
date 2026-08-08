# Architecture Documentation

## Overview

The Network Traffic Analyzer is designed as a modular system that captures, parses, analyzes, and visualizes network traffic in real-time.

## High-Level Architecture

```
[Network Interface]
        |
   [Capture Engine]  (Scapy sniff / raw socket loop)
        |
   [Packet Parser]  --> normalizes packets into structured events
        |
   [Aggregator/Stats Engine]  --> rolling counters, top-N tracking
        |             \
        |              --> [Anomaly Detector] --> [Alert Manager] --> log/console/dashboard
        |
   [Storage Layer] (in-memory + SQLite)
        |
   [API Layer] (FastAPI)
        |
   [Dashboard] (Web UI or Terminal UI)
```

## Component Design

### Capture Module (`capture/`)
- **sniffer.py**: Network packet capture using Scapy or raw sockets
- **parser.py**: Protocol header parsing (Ethernet, IP, TCP, UDP, ICMP, DNS, HTTP)

Responsibilities:
- Interface with network hardware/OS
- Handle privilege requirements
- Read/write .pcap files
- Parse raw bytes into structured packet events

### Analysis Module (`analysis/`)
- **stats.py**: Statistics aggregation and rolling calculations *(implemented — Phase 3)*
- **anomaly_detector.py**: Pattern detection for suspicious traffic *(planned — Phase 5)*

Responsibilities:
- Track packet/byte counters by protocol
- Maintain top-N talkers and ports
- Track active flows (5-tuple connections)
- Detect anomalies (port scans, traffic spikes, failed connections)

### Storage Module (`storage/`)
- **db.py**: Data persistence layer (in-memory + SQLite)

Responsibilities:
- In-memory storage for live/recent data
- SQLite persistence for historical data and logs
- Data retention management

### API Module (`api/`)
- **server.py**: FastAPI backend for web dashboard

Responsibilities:
- REST/WebSocket endpoints for live stats
- Serve frontend assets
- Real-time data push to clients

### Dashboard Module (`dashboard/`)
- **terminal_ui.py**: Rich/textual-based terminal interface
- **web/**: HTML/JS frontend for web dashboard

Responsibilities:
- Real-time visualization of traffic statistics
- Alert display
- User interaction and filtering

### Config Module (`config/`)
- **config.yaml**: Configuration file template

Responsibilities:
- Interface selection
- Alert thresholds
- Dashboard mode selection
- Logging configuration

## Data Models

### Packet Event
Implemented in `capture/parser.py`. Fields are optional wherever a layer may
legitimately be absent (an ARP packet has no IP/TTL; a UDP packet has no TCP
flags), so downstream layers can depend on a single flat record regardless of
the underlying protocol stack.

```python
@dataclass
class PacketEvent:
    timestamp: float
    src_ip: str | None          # None for non-IP packets
    dst_ip: str | None
    src_port: int | None        # None when transport has no ports (ICMP/ARP)
    dst_port: int | None
    protocol: str               # highest meaningful label: DNS/HTTP/TCP/UDP/ICMP/ARP/...
    length: int
    tcp_flags: str | None       # canonical "SYN,ACK"; None for non-TCP
    ttl: int | None             # IPv4 TTL or IPv6 hop limit
    interface: str = ""
    # Optional application-layer enrichment:
    dns_qname: str | None = None
    dns_qr: bool | None = None  # False=query, True=response
    http_method: str | None = None
    http_host: str | None = None
```

### Flow / Connection
Implemented in `analysis/stats.py`. Keyed by a direction-independent 5-tuple so
both directions of a connection aggregate into one flow (see Decision 12).
`flow_id` is derived from the endpoints and protocol.

```python
@dataclass
class Flow:
    src_ip: str | None       # first-seen (initiator) endpoint
    dst_ip: str | None
    src_port: int | None
    dst_port: int | None
    protocol: str
    start_time: float
    last_seen: float
    packet_count: int = 0
    byte_count: int = 0
    state: str = "NEW"       # SYN_SENT/ESTABLISHED/CLOSING/CLOSED/RESET/ACTIVE
    # flow_id: str           # property: direction-independent 5-tuple key
```

### Alert
```python
@dataclass
class Alert:
    alert_id: str
    timestamp: float
    type: str
    severity: str
    source_ip: str
    description: str
    raw_evidence: Dict[str, Any]
```

## Key Algorithms

### Top-N Tracking
Uses a min-heap or sorted counter updated incrementally per packet to efficiently maintain top talkers and ports without full re-sorting.

### Port Scan Detection
Sliding time window per source IP tracking distinct destination ports contacted. Alert triggered when count exceeds threshold within the window.

### Traffic Spike Detection
Exponential moving average (EMA) of packets-per-second. Alert when current rate exceeds EMA by a configurable multiplier.

## Design Decisions

### Decision 1: Python + Scapy for v1
**Rationale**: Fastest prototyping path, rich protocol support. Performance can be optimized later by moving critical paths to C/Go if needed.

### Decision 2: Dual dashboard modes (terminal + web)
**Rationale**: Terminal mode provides zero-overhead option for lightweight use; web mode provides richer visualization. Terminal is primary for v1.

### Decision 3: In-memory + SQLite hybrid storage
**Rationale**: Avoids full database server overhead while enabling persistence. In-memory provides fast access for live stats; SQLite for historical queries.

### Decision 4: Feature-branch git workflow
**Rationale**: Enables code review, rollback, and clear history. Each phase gets its own branch merged to main when stable.

### Decision 5: Minimum Python 3.10
**Rationale**: Python 3.9 reached end-of-life (Oct 2025) and is no longer supported by the pinned mypy, which refuses `python_version = "3.9"`. Raising the floor to 3.10 also lets the code use PEP 604 (`X | None`) union syntax natively. `black`, `ruff`, and `mypy` target versions were aligned to match.

### Decision 6: Offline capture loads the full Scapy layer registry
**Rationale**: `PcapReader` alone does not register link-layer (DLT) handlers, so it decodes fixtures as opaque `Raw` packets and emits an "unknown LL type" warning. The offline path imports `scapy.layers.all` (lazily, inside the read method) to populate the registry so packets decode as Ethernet/IP/TCP/etc. The import is lazy to keep module import cheap and privilege-free.

### Decision 7: Explicit setuptools package discovery
**Rationale**: Flat-layout auto-discovery fails when runtime-created directories (`logs/`, `captures/`) sit beside the source packages. `pyproject.toml` pins the discoverable packages (`capture`, `analysis`, `storage`, `api`, `dashboard`) explicitly so editable installs are deterministic.

### Decision 8: Parsing is decoupled from capture
**Rationale**: `parser.py` accepts an already-dissected Scapy `Packet` and returns a flat `PacketEvent`; it never touches the network. This keeps the analysis, storage, and dashboard layers dependent only on `PacketEvent` (not on Scapy internals), and lets the parser be unit-tested with hand-built packets and zero privileges. Tests round-trip packets through raw bytes (`Ether(bytes(pkt))`) to force real dissection while avoiding Scapy's lazy address resolution, which would otherwise try to open a live socket.

### Decision 9: Malformed packets are skipped, not fatal
**Rationale**: A single truncated or corrupt frame must never stop a capture. `parse_packet()` wraps dissection in a narrow `except` (IndexError/AttributeError/ValueError/UnicodeDecodeError/struct error), logs at DEBUG, and returns `None`. `parse_many()` simply omits the failures. This favors capture resilience over strictness, matching a monitoring tool's need to keep running on noisy wires.

### Decision 10: DNS `qd` accessed as a `PacketListField`
**Rationale**: Scapy 2.5+ exposes DNS `qd` as a list of question records; reading `dns.qd.qname` directly emits a `DeprecationWarning` on real dissected traffic. `_dns_first_qname()` detects the list form and indexes `qd[0]`, falling back to the legacy scalar form, so the parser is warning-free across Scapy versions.

### Decision 11: Stats engine is incremental and capture-independent
**Rationale**: `TrafficStats.update()` folds each `PacketEvent` into running counters in O(1) amortized time (the only non-constant work is bounded rolling-window eviction), so the engine keeps pace with a live capture without periodic full recalculation. Like the parser, it depends only on `PacketEvent` — no Scapy, no sockets — so it is unit-tested with synthetic event sequences. This is the "Aggregator/Stats Engine" box in the high-level architecture.

### Decision 12: Direction-independent flow keys (bidirectional connections)
**Rationale**: The PRD models a flow as a 5-tuple, but a *connection* is inherently bidirectional. `flow_key()` sorts the two `(ip, port)` endpoints before hashing, so a packet and its reply map to the same flow and a connection appears once in the flows table. The `Flow` retains the first-seen endpoint as `src_*` to give a stable initiator orientation for display. Portless protocols (ICMP) use a sentinel port of `-1` in the key.

### Decision 13: Coarse, flag-only TCP state machine
**Rationale**: A full TCP state machine would require sequence-number tracking and per-direction state. For a connections table we only need human-meaningful status, so the machine derives state from observed flags alone: `SYN_SENT` → `ESTABLISHED` (on SYN+ACK or a later bare ACK) → `CLOSING` (first FIN) → `CLOSED` (second FIN), with `RESET` on RST and `ACTIVE` for non-TCP flows. Documented as intentionally approximate.

### Decision 14: Rolling window driven by event timestamps
**Rationale**: Rate calculations use each event's own timestamp rather than wall-clock time. This makes the window deterministic and unit-testable (tests inject timestamps), lets offline `.pcap` replay produce meaningful rates, and keeps the engine free of `time.time()` side effects. Top-N is served by `collections.Counter.most_common()` (sort at query time) rather than a maintained heap — simpler, with no staleness bugs, and adequate for the PRD's target throughput.

## Performance Considerations

- Packet capture runs in a separate thread/process to avoid blocking UI
- Stats updates are batched rather than per-packet recalculation
- In-memory history is capped (e.g., last 60 minutes) with periodic flush to SQLite
- Target: Handle 1,000-5,000 packets/sec on typical home network load

## Security Considerations

- Requires root/admin privileges - clearly documented
- Never transmits captured data externally
- Ethical use guidelines prominently displayed
- Private key detection in pre-commit hooks

## Testing Strategy

- Unit tests for parser (known byte sequences)
- Integration tests using pre-recorded .pcap fixtures
- Simulated attack scenarios (nmap scans, traffic spikes) in isolated VM
- Coverage target: >80% for parsing and analysis logic

## Future Enhancements

- Support for additional protocols (HTTPS metadata, QUIC, etc.)
- Machine learning-based anomaly detection
- Distributed capture across multiple interfaces
- Performance optimization with C extensions or Go rewrite of hot paths
