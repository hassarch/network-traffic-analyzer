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
- **stats.py**: Statistics aggregation and rolling calculations
- **anomaly_detector.py**: Pattern detection for suspicious traffic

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
```python
@dataclass
class PacketEvent:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    length: int
    tcp_flags: Optional[str]
    ttl: int
    interface: str
```

### Flow / Connection
```python
@dataclass
class Flow:
    flow_id: str  # hash of 5-tuple
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    start_time: float
    last_seen: float
    packet_count: int
    byte_count: int
    state: str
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
