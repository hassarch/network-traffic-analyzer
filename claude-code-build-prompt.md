# Claude Code Build Prompt — Network Traffic Analyzer

Copy everything below into Claude Code (in your empty project folder) to kick off the build.

---

```
I want you to build a production-quality "Network Traffic Analyzer" project from scratch,
following the PRD below. Work incrementally, phase by phase, and treat this like a real
production codebase — not a one-off script.

## Ground rules for how you work

1. Set up proper git structure from the very first commit:
   - Initialize git, create a `.gitignore` (Python, venv, OS files, editor files, logs, .pcap
     captures, SQLite db files).
   - Use a feature-branch workflow: create a branch per phase (e.g. `phase-1-capture`,
     `phase-2-parsing`), commit incrementally with clear conventional commit messages
     (feat:, fix:, docs:, test:, chore:), and merge to main when a phase is complete and
     tested. Explain each git command you run and why.
   - Tag a version (e.g. v0.1.0) at the end of each completed phase.

2. Documentation as you go, not at the end:
   - Maintain a README.md from commit #1 that stays accurate (setup instructions, usage,
     current feature status).
   - Add docstrings/comments for all non-trivial functions and modules.
   - Maintain a CHANGELOG.md following Keep a Changelog format.
   - Add an ARCHITECTURE.md explaining the design once the core structure exists.
   - Add a CONTRIBUTING.md with setup/dev workflow instructions.

3. Testing:
   - Write unit tests alongside each feature (not after), using pytest.
   - Include sample/test .pcap fixtures for parser tests instead of relying only on live
     capture.
   - Aim for meaningful coverage on parsing and analysis logic in particular.

4. Code quality:
   - Use type hints throughout.
   - Follow PEP8, use black/ruff for formatting/linting, and set up pre-commit hooks for
     both.
   - Structure the project using the layout in the PRD's appendix (capture/, analysis/,
     storage/, api/, dashboard/, config/, tests/).
   - Use a virtual environment and a requirements.txt (or pyproject.toml with proper
     dependency groups for dev vs runtime).

5. Process:
   - Before writing code for a phase, briefly restate what you're about to build and ask
     me to confirm if anything is ambiguous — otherwise proceed.
   - After each phase, show me: what was built, how to run/test it, and what the git log
     looks like.
   - Stop and wait for my go-ahead before moving to the next phase, unless I say
     "continue through all phases."
   - If you hit a design decision not covered by the PRD (e.g. exact library version,
     exact alert threshold default), make a reasonable choice, document it in
     ARCHITECTURE.md under a "Decisions" section, and keep moving instead of blocking on
     me.

## Build phases (in order)

### Phase 0 — Project scaffolding
- Initialize git repo, folder structure, virtual environment, requirements/pyproject,
  README skeleton, .gitignore, pre-commit config (black, ruff), and a basic pytest setup
  with one placeholder test.
- First commit: "chore: initial project scaffolding".

### Phase 1 — Packet capture (MVP)
- Build the capture engine using Scapy: live capture from a specified interface, plus
  ability to read from a .pcap file.
- Handle start/stop cleanly (signal handling), and fail with a clear, helpful error if not
  run with sufficient privileges.
- CLI entry point (e.g. `python -m capture.sniffer --interface eth0`) that prints raw
  packet count and basic metadata (timestamp, length) to console.
- Unit tests using a sample .pcap fixture.

### Phase 2 — Protocol parsing
- Parse Ethernet, IPv4/IPv6, TCP, UDP, ICMP headers.
- Parse DNS queries/responses and plaintext HTTP where feasible.
- Extract src/dst IP, src/dst port, protocol, size, TCP flags, TTL into a structured
  "Packet Event" data class (per the PRD's data model).
- Handle malformed/truncated packets without crashing — log and skip.
- Unit tests covering each protocol type with known byte sequences/fixtures, targeting the
  PRD's ≥99% correct-classification acceptance criterion.

### Phase 3 — Stats & aggregation engine
- Rolling counters: total packets/bytes by protocol, top-N talkers, top-N ports, active
  flows table (5-tuple based), rolling time-window rates.
- Design this as a clean, testable module decoupled from capture (takes Packet Events in,
  produces stats out) so it can be unit ttested without live traffic.
- Tests for top-N logic and flow tracking using synthetic packet event sequences.

### Phase 4 — Terminal dashboard
- Live-updating terminal UI (using `rich` or `textual`) showing protocol breakdown, top
  talkers, top ports, active connections, and current packet/byte rate.
- This becomes the default, dependency-light way to run the tool end-to-end.

### Phase 5 — Anomaly detection & alerts
- Implement port scan detection (distinct ports per source IP in a sliding window),
  traffic spike detection (EMA-based), and repeated failed connection detection, per the
  PRD.
- Alert Manager that surfaces alerts to the terminal dashboard and logs them to a file
  (structured, e.g. JSON lines).
- Config file (YAML) for thresholds; document every default and why it was chosen.
- Tests using synthetic attack-pattern packet sequences (simulate a port scan in test
  data, assert an alert fires; assert normal traffic does not false-positive).

### Phase 6 — Web dashboard (optional/stretch)
- FastAPI backend exposing REST/WebSocket endpoints for live stats and alerts.
- Simple frontend (HTML/JS + Chart.js) showing traffic-over-time graph, protocol
  distribution, top talkers table, active connections, and alerts feed.
- Keep this decoupled enough that the terminal dashboard keeps working independently.

### Phase 7 — Export, filtering, config polish
- Save captures to standard .pcap (verify it opens correctly in Wireshark).
- Support BPF-style capture filters.
- Post-capture filtering/search (by IP, port, protocol) in whichever dashboard is active.
- Finalize config file options, validate config on startup with clear error messages for
  invalid values.

### Phase 8 — Final production polish
- Full README pass: installation, quickstart, usage examples, screenshots/GIF if
  possible, troubleshooting section, legal/ethical use notice (own network / explicit
  permission only).
- ARCHITECTURE.md finalized with diagrams (ASCII is fine) matching what was actually
  built.
- CHANGELOG.md finalized for v1.0.0.
- Tag release v1.0.0.
- Summarize test coverage and any known limitations.

## PRD reference

Use the following PRD as the source of truth for scope, data models, and acceptance
criteria. Where this prompt and the PRD differ, the PRD wins on "what," this prompt wins
on "how" (process/workflow).

[PASTE THE FULL PRD CONTENT HERE]

## Start

Start with Phase 0 now. Confirm the plan briefly, then scaffold the project.
```

---

## How to use this

1. Open Claude Code in an empty project folder.
2. Paste the block above (everything inside the triple backticks) as your first message.
3. Replace `[PASTE THE FULL PRD CONTENT HERE]` with the full text of the PRD document from
   your previous request (`network-traffic-analyzer-prd.md`).
4. Claude Code will scaffold Phase 0 and then pause for your review before continuing —
   respond `continue` (or give feedback) after reviewing each phase.

If you'd rather not paste the whole PRD by hand, tell Claude Code to first read
`network-traffic-analyzer-prd.md` from the repo — just drop that file into the project
folder before starting and adjust the prompt's last line to say "Read
`network-traffic-analyzer-prd.md` in this folder for the full PRD, then start with Phase 0."
