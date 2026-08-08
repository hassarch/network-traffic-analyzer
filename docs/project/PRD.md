# Product Requirements Document: Network Traffic Analyzer

**Version:** 1.0
**Status:** Draft
**Owner:** [Your Name]
**Last Updated:** August 6, 2026

---

## 1. Overview

### 1.1 Summary
The Network Traffic Analyzer is a tool that captures live network packets from a network interface, parses their protocol headers, and presents real-time statistics, visualizations, and anomaly alerts about traffic on the network. It is intended as both a learning project (systems/networking fundamentals) and a portfolio-grade tool comparable in spirit to lightweight versions of Wireshark or tcpdump, but with an analysis and dashboard layer on top.

### 1.2 Problem Statement
Understanding what's happening on a network — which devices are talking, what protocols dominate, whether something suspicious is occurring — normally requires manually running and interpreting tools like Wireshark or tcpdump, which have a steep learning curve and don't provide out-of-the-box analytics or alerting. There's a need for a lightweight, self-built tool that captures traffic and turns it into readable, actionable insight.

### 1.3 Goals
- Capture and parse live network traffic accurately across common protocols.
- Present real-time and historical statistics in a readable format (terminal or web dashboard).
- Detect and flag basic anomalies (port scans, traffic spikes, suspicious patterns).
- Be modular and extensible so features can be added incrementally.
- Serve as a demonstrable, well-documented portfolio project.

### 1.4 Non-Goals
- Not a replacement for enterprise-grade IDS/IPS systems (e.g., Snort, Suricata).
- Not intended to decrypt TLS traffic or perform deep packet inspection of encrypted payloads.
- Not designed for capturing/analyzing traffic on networks the user doesn't own or have explicit permission to monitor.
- Not building a full packet-crafting/injection tool (capture and analysis only, at least in v1).

---

## 2. Target Users / Use Cases

| User | Use Case |
|---|---|
| Student / self-learner | Understand how packets, protocols, and headers work in practice |
| Home network owner | Monitor devices, spot bandwidth hogs, catch unusual activity |
| Security hobbyist | Practice basic traffic analysis and anomaly detection |
| Recruiter / portfolio viewer | Evaluate the builder's networking and systems programming skill |

---

## 3. Scope & Feature Breakdown

### Phase 1 — Packet Capture (MVP)
- Capture live packets from a specified network interface.
- Support both live capture and reading from a `.pcap` file.
- Graceful start/stop of capture (signal handling, clean exit).
- Require and check for elevated privileges; fail with a clear error message if not present.

**Acceptance criteria:** Tool can sniff an interface and print raw packet count and basic metadata (timestamp, length) to console.

### Phase 2 — Protocol Parsing
- Parse Ethernet, IP (v4 and v6), TCP, UDP, ICMP headers.
- Parse common application-layer protocols where feasible: DNS queries/responses, HTTP (unencrypted only).
- Extract: source/destination IP, source/destination port, protocol type, packet size, TCP flags, TTL.
- Handle malformed/truncated packets without crashing.

**Acceptance criteria:** For a sample of 1,000 mixed packets, correctly identify protocol and endpoints for ≥99% without error.

### Phase 3 — Statistics & Aggregation
- Track total packets/bytes captured, broken down by protocol.
- Top talkers: top N source/destination IPs by byte count.
- Top ports/services by connection count.
- Connections table: active TCP/UDP flows (5-tuple: src IP, src port, dst IP, dst port, protocol).
- Rolling time-window stats (e.g., traffic in the last 60 seconds) for live rate calculations.

**Acceptance criteria:** Stats update in real time with <2 second lag; numbers reconcile with a Wireshark capture of the same traffic within a small margin of error.

### Phase 4 — Visualization / Dashboard
- Terminal UI mode (using a library like `rich` or `textual`) for lightweight use.
- Optional web dashboard (Flask/FastAPI backend + simple frontend or charting library) showing:
  - Live traffic-over-time line graph
  - Protocol distribution pie/bar chart
  - Top talkers table
  - Active connections table
- Auto-refresh without full page reload (polling or WebSocket).

**Acceptance criteria:** Dashboard reflects live capture state within a few seconds of a change; usable on a single screen without scrolling for core stats.

### Phase 5 — Anomaly Detection & Alerts
- Port scan detection (many distinct ports contacted from one source in a short window).
- Traffic spike detection (byte/packet rate exceeding a configurable threshold).
- Repeated failed connection attempts (e.g., many TCP SYN with no completed handshake).
- Plaintext credential pattern detection in unencrypted HTTP traffic (educational feature, clearly flagged as such).
- Configurable thresholds via a config file.
- Alerts surfaced in both terminal/dashboard and optionally logged to file.

**Acceptance criteria:** Simulated port scan (e.g., via `nmap` against a test VM) triggers an alert within a defined detection window (e.g., 5 seconds) with no more than a small number of false positives in normal traffic baseline testing.

### Phase 6 — Export, Filtering & Config
- Save captured traffic to standard `.pcap` format (importable into Wireshark).
- Support BPF-style capture filters (e.g., `tcp port 80`).
- Support post-capture filtering/search in the dashboard (by IP, port, protocol).
- Config file (YAML/JSON) for: interface name, alert thresholds, dashboard port, log file path, retention settings.

**Acceptance criteria:** Exported `.pcap` opens correctly in Wireshark; config changes take effect without code changes.

---

## 4. Technical Design

### 4.1 Tech Stack (recommended)
| Layer | Choice | Notes |
|---|---|---|
| Capture/parsing | Python + Scapy | Fastest to prototype; swap for `libpcap`/C or Go `gopacket` if performance becomes a bottleneck |
| Backend/API | Flask or FastAPI | Serves dashboard data, exposes REST/WebSocket endpoints |
| Frontend | Simple HTML/JS + Chart.js, or `rich`/`textual` for terminal-only mode | Pick one primary mode for v1 |
| Storage | In-memory (for live stats) + SQLite (for historical/log persistence) | Avoids overhead of a full DB server |
| Config | YAML file | Human-readable, easy to edit |

### 4.2 High-Level Architecture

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
   [API Layer] (Flask/FastAPI)
        |
   [Dashboard] (Web UI or Terminal UI)
```

### 4.3 Data Model (example)

**Packet Event**
```
timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
length, tcp_flags, ttl, interface
```

**Flow / Connection**
```
flow_id (5-tuple hash), src_ip, dst_ip, src_port, dst_port,
protocol, start_time, last_seen, packet_count, byte_count, state
```

**Alert**
```
alert_id, timestamp, type, severity, source_ip, description, raw_evidence
```

### 4.4 Key Algorithms
- **Top-N talkers:** min-heap or sorted counter, updated incrementally per packet.
- **Port scan detection:** sliding time window per source IP; count distinct destination ports; threshold-based trigger.
- **Rate/spike detection:** exponential moving average (EMA) of packets-per-second; alert if current rate exceeds EMA by a configurable multiplier.

### 4.5 Performance Considerations
- Use packet capture in a separate thread/process from the dashboard/API to avoid blocking.
- Batch stats updates rather than recalculating from scratch per packet.
- Cap in-memory history (e.g., last N minutes) and periodically flush older data to SQLite or discard.

---

## 5. Non-Functional Requirements

| Category | Requirement |
|---|---|
| Performance | Handle at least 1,000–5,000 packets/sec on typical home network load without dropping packets or freezing UI |
| Reliability | Capture engine should not crash on malformed packets; must degrade gracefully |
| Security | Requires root/admin privileges — document this clearly; never transmit captured data externally |
| Portability | Should run on Linux at minimum; macOS/Windows support as a stretch goal |
| Usability | Setup should take under 10 minutes from clone to first live capture |
| Legal/Ethical | Clear documentation that the tool must only be used on networks the user owns or has explicit permission to monitor |

---

## 6. Milestones / Timeline (suggested)

| Milestone | Deliverable | Est. Time |
|---|---|---|
| M1 | Basic capture + raw packet printout | 2–3 days |
| M2 | Protocol parsing (IP/TCP/UDP/ICMP/DNS) | 3–5 days |
| M3 | Stats engine + top talkers/ports | 3–4 days |
| M4 | Terminal dashboard | 2–3 days |
| M5 | Web dashboard (optional) | 4–6 days |
| M6 | Anomaly detection + alerts | 4–5 days |
| M7 | Export, filtering, config, polish, docs | 3–5 days |

Total estimate: **~3–4 weeks** part-time, faster if scoped to terminal-only dashboard and fewer protocols.

---

## 7. Risks & Open Questions

| Risk/Question | Notes |
|---|---|
| Packet loss under high traffic | May need to move from Python/Scapy to a lower-level language if performance is insufficient |
| Privilege requirements | Raw packet capture needs elevated permissions — affects how the tool is packaged/run |
| False positives in anomaly detection | Thresholds will need tuning against real baseline traffic |
| Scope creep | Web dashboard + anomaly detection + export are all substantial; may need to cut scope for v1 |
| Legal considerations | Must clearly scope the tool to consented/owned networks only |

---

## 8. Success Metrics
- Correctly parses and classifies ≥99% of packets across major protocols in test captures.
- Dashboard/stats update with less than 2 seconds of latency under normal load.
- Successfully detects simulated port scan and traffic spike scenarios in testing.
- Exported `.pcap` files are valid and open correctly in Wireshark.
- README and setup docs allow a new user to get a working capture running in under 10 minutes.

---

## 9. Appendix

### 9.1 Suggested Project Structure
```
network-traffic-analyzer/
├── capture/
│   ├── sniffer.py
│   └── parser.py
├── analysis/
│   ├── stats.py
│   └── anomaly_detector.py
├── storage/
│   └── db.py
├── api/
│   └── server.py
├── dashboard/
│   ├── terminal_ui.py
│   └── web/
├── config/
│   └── config.yaml
├── tests/
├── README.md
└── requirements.txt
```

### 9.2 Example Config File
```yaml
interface: eth0
dashboard:
  mode: web       # web | terminal
  port: 5000
alerts:
  port_scan_threshold: 15   # distinct ports in window
  port_scan_window_sec: 5
  traffic_spike_multiplier: 3
logging:
  log_file: logs/alerts.log
  retention_minutes: 60
```

### 9.3 Testing Approach
- Unit tests for parser (feed known byte sequences, assert correct field extraction).
- Integration tests using pre-recorded `.pcap` sample files.
- Simulated attack testing in an isolated VM/lab (e.g., `nmap` scans, `hping3` floods) to validate anomaly detection.
