# Phase 7: Export & Filtering - Implementation Plan

**Version Target:** v0.7.0
**Status:** Planning
**Priority:** High

---

## Overview

Phase 7 focuses on adding data export capabilities and advanced filtering features to make the Network Traffic Analyzer more practical for real-world analysis workflows.

## Goals

1. **Export Captured Packets** - Save filtered/analyzed traffic to pcap files
2. **Advanced Filtering** - Complex filter expressions beyond BPF
3. **Alert Export** - Save alerts to structured formats (JSON, CSV)
4. **Session Management** - Save/load analysis sessions
5. **Configuration Management** - Runtime config updates

---

## Features Breakdown

### Feature 1: Pcap Export (Priority: HIGH)
**File:** `storage/pcap_writer.py`

**Capabilities:**
- Save captured packets to pcap format
- Filter packets before export (by protocol, IP, port, time range)
- Append to existing pcap files
- Export statistics alongside pcap

**CLI Integration:**
```bash
# Save all captured packets
python -m capture.sniffer --interface eth0 --output capture.pcap

# Save filtered packets (combine with BPF)
python -m capture.sniffer --interface eth0 --filter "tcp port 80" --output http.pcap

# Export from existing pcap (re-filter)
python -m capture.sniffer --pcap input.pcap --output filtered.pcap --export-filter "src 192.168.1.100"
```

**Implementation:**
```python
class PcapWriter:
    def __init__(self, output_path: Path, append: bool = False)
    def write_packet(self, packet: Packet) -> None
    def write_packets(self, packets: list[Packet]) -> None
    def close(self) -> None
    def __enter__/__exit__ for context manager
```

### Feature 2: Alert Export (Priority: HIGH)
**File:** `analysis/alert_exporter.py`

**Formats:**
- JSON (structured, machine-readable)
- CSV (spreadsheet-compatible)
- Markdown (human-readable reports)
- Syslog format (integration with SIEM)

**CLI Integration:**
```bash
# Export alerts to JSON
python -m capture.sniffer --interface eth0 --detect-anomalies --export-alerts alerts.json

# Export to CSV
python -m capture.sniffer --pcap capture.pcap --detect-anomalies --export-alerts alerts.csv --format csv
```

**Implementation:**
```python
class AlertExporter:
    @staticmethod
    def to_json(alerts: list[Alert], output_path: Path) -> None
    @staticmethod
    def to_csv(alerts: list[Alert], output_path: Path) -> None
    @staticmethod
    def to_markdown(alerts: list[Alert], output_path: Path) -> None
    @staticmethod
    def to_syslog(alert: Alert) -> str
```

### Feature 3: Advanced Filtering (Priority: MEDIUM)
**File:** `analysis/filter_engine.py`

**Filter Expressions:**
- Logical operators: AND, OR, NOT
- Time ranges: `time > "2026-08-10 14:00:00"`
- Protocol matching: `protocol == "TCP"`
- IP/Port matching: `src_ip == "192.168.1.100"` or `dst_port in [80, 443]`
- Packet size: `length > 1000`
- Alert filtering: `alert_type == "PORT_SCAN" and severity == "HIGH"`

**Examples:**
```python
# Complex filter
filter_expr = "(protocol == TCP and dst_port == 80) or (protocol == UDP and src_port == 53)"

# Time-based filter
filter_expr = "timestamp > '2026-08-10 14:00:00' and timestamp < '2026-08-10 15:00:00'"

# Combined with alerts
filter_expr = "has_alert and alert.severity in ['HIGH', 'CRITICAL']"
```

**Implementation:**
```python
class FilterEngine:
    def __init__(self, expression: str)
    def matches(self, packet: PacketEvent) -> bool
    def filter_packets(self, packets: list[PacketEvent]) -> list[PacketEvent]
    def filter_alerts(self, alerts: list[Alert]) -> list[Alert]
```

### Feature 4: Statistics Export (Priority: MEDIUM)
**File:** `analysis/stats_exporter.py`

**Export Formats:**
- JSON (complete stats snapshot)
- CSV (for spreadsheet analysis)
- Text report (human-readable summary)

**CLI Integration:**
```bash
# Export statistics to JSON
python -m capture.sniffer --pcap sample.pcap --stats --export-stats stats.json

# Generate report
python -m capture.sniffer --pcap sample.pcap --stats --export-stats report.md --format markdown
```

**Implementation:**
```python
class StatsExporter:
    @staticmethod
    def export_snapshot(snapshot: StatsSnapshot, output_path: Path, format: str) -> None
    @staticmethod
    def to_json(snapshot: StatsSnapshot) -> dict
    @staticmethod
    def to_csv(snapshot: StatsSnapshot) -> str
    @staticmethod
    def to_markdown(snapshot: StatsSnapshot) -> str
```

### Feature 5: Session Management (Priority: LOW)
**File:** `storage/session_manager.py`

**Capabilities:**
- Save complete analysis session (packets, stats, alerts, filters)
- Load and resume analysis
- Session metadata (capture time, interface, filters used)

**Format:** Custom JSON/ZIP format with:
- `session.json` - metadata
- `packets.pcap` - captured packets
- `stats.json` - statistics snapshot
- `alerts.json` - detected alerts
- `config.json` - configuration used

---

## Implementation Order

### Sprint 1: Core Export (v0.7.0-alpha)
1. ✅ Create `storage/pcap_writer.py`
2. ✅ Integrate pcap export into CLI (`--output` flag)
3. ✅ Tests for pcap writing
4. ✅ Update documentation

### Sprint 2: Alert Export (v0.7.0-beta)
1. ✅ Create `analysis/alert_exporter.py`
2. ✅ Implement JSON/CSV/Markdown exporters
3. ✅ CLI integration (`--export-alerts` flag)
4. ✅ Tests for all export formats
5. ✅ Update documentation

### Sprint 3: Advanced Filtering (v0.7.0-rc)
1. ✅ Create `analysis/filter_engine.py`
2. ✅ Implement expression parser
3. ✅ Implement filter matching logic
4. ✅ CLI integration (`--export-filter` flag)
5. ✅ Tests for filter expressions
6. ✅ Update documentation

### Sprint 4: Polish & Release (v0.7.0)
1. ✅ Stats exporter
2. ✅ Session management (optional)
3. ✅ Integration tests
4. ✅ Performance testing
5. ✅ Documentation completion
6. ✅ Release v0.7.0

---

## Technical Design

### Architecture Integration

```
[Capture Engine] → [Parser] → [PacketEvent]
                                    ↓
                         ┌──────────┴──────────┐
                         ↓                     ↓
                   [Stats Engine]      [Anomaly Detector]
                         ↓                     ↓
                    [Dashboard]            [Alerts]
                         ↓                     ↓
                   [Exporters] ←──────────────┘
                         ↓
              ┌──────────┼──────────┐
              ↓          ↓          ↓
         [PcapWriter] [AlertExporter] [StatsExporter]
```

### File Structure

```
storage/
├── __init__.py
├── pcap_writer.py          # Pcap file writing
├── session_manager.py      # Session save/load
└── db.py                   # Future: SQLite persistence

analysis/
├── __init__.py
├── stats.py                # Existing
├── anomaly_detector.py     # Existing
├── alert_exporter.py       # NEW: Alert export
├── stats_exporter.py       # NEW: Stats export
└── filter_engine.py        # NEW: Advanced filtering
```

### CLI Changes

New flags for `capture/sniffer.py`:
- `--output PATH` - Export packets to pcap
- `--export-alerts PATH` - Export alerts
- `--export-stats PATH` - Export statistics
- `--export-filter EXPR` - Filter expression for export
- `--format {json,csv,markdown}` - Export format

---

## Testing Strategy

### Unit Tests
- `tests/test_pcap_writer.py` - Test pcap writing
- `tests/test_alert_exporter.py` - Test alert export formats
- `tests/test_stats_exporter.py` - Test stats export
- `tests/test_filter_engine.py` - Test filter expressions

### Integration Tests
- Export from live capture
- Export from pcap file
- Export with filters
- Export with anomaly detection

### Test Coverage Target
- Unit tests: >90% coverage
- Integration tests: All export paths

---

## Configuration

### config.yaml additions

```yaml
export:
  auto_save: false              # Auto-save on exit
  output_dir: "captures"        # Default output directory
  pcap_format: "pcap"           # pcap or pcapng
  alerts_format: "json"         # json, csv, or markdown
  stats_format: "json"          # json, csv, or markdown
  compression: false            # Compress exports
```

---

## Success Criteria

### Must Have
- [x] Export captured packets to pcap format
- [x] Export alerts to JSON format
- [x] Export alerts to CSV format
- [x] CLI integration for all exports
- [x] >90% test coverage
- [x] Complete documentation

### Should Have
- [x] Advanced filtering engine
- [x] Stats export to JSON
- [x] Markdown report generation
- [x] Export filters working

### Nice to Have
- [ ] Session save/load
- [ ] Syslog format for alerts
- [ ] Compressed exports
- [ ] Real-time export during capture

---

## Documentation Updates

### Files to Update
1. **README.md** - Add Phase 7 features, update examples
2. **CHANGELOG.md** - v0.7.0 entry
3. **ARCHITECTURE.md** - Export/filtering architecture
4. **HOW_TO_RUN.md** - Export usage examples
5. **PROJECT_STATUS.md** - Update phase status
6. Create **EXPORT_GUIDE.md** - Complete export reference

---

## Performance Considerations

### Pcap Writing
- Buffered writes (don't write per packet)
- Async I/O for large exports
- Memory management for large captures

### Filtering
- Compile filter expressions once
- Short-circuit evaluation for complex filters
- Index-based filtering where possible

### Alert Export
- Batch export at end of capture
- Streaming export for long captures
- Compression for large alert sets

---

## Timeline Estimate

- **Sprint 1 (Core Export):** 2-3 hours
- **Sprint 2 (Alert Export):** 1-2 hours
- **Sprint 3 (Advanced Filtering):** 2-3 hours
- **Sprint 4 (Polish):** 1-2 hours

**Total:** 6-10 hours for complete Phase 7

---

## Next Steps

1. Create feature branch: `phase-7-export-filtering`
2. Implement `storage/pcap_writer.py`
3. Add CLI integration for `--output` flag
4. Write tests
5. Update documentation
6. Continue with alert export...

---

**Status:** Ready to begin implementation
**Branch:** phase-7-export-filtering
**Target Version:** v0.7.0
