# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Phase 1: Packet capture engine (`capture/sniffer.py`)
  - `PacketSniffer` supporting offline `.pcap` reading and live interface capture
  - CLI entry point `python -m capture.sniffer` printing per-packet timestamp,
    length, and protocol summary plus a running packet/byte total
  - Clean start/stop via SIGINT/SIGTERM handling and an explicit stop request
  - Clear, actionable error (exit code 2) when live capture lacks privileges
  - Optional BPF capture filter and packet-count limit
- Unit tests for the capture engine using a checked-in `.pcap` fixture and
  mocked live capture (`tests/test_sniffer.py`)
- `.gitignore` exception so `tests/fixtures/*.pcap` fixtures are tracked

### Changed
- Raised minimum supported Python from 3.9 to 3.10 (3.9 is end-of-life and
  unsupported by the pinned mypy); aligned black/ruff/mypy target versions
- Configured explicit setuptools package discovery and moved ruff lint settings
  under `[tool.ruff.lint]`

## [0.1.0] - 2026-08-06

### Added
- Phase 0: Project scaffolding complete
- Git repository initialization
- Project folder structure
- Development tooling setup (black, ruff, pre-commit)
- Basic pytest configuration
- Documentation skeleton (README, CHANGELOG, CONTRIBUTING, ARCHITECTURE)
