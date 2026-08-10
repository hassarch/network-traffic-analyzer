# Release Notes

This directory contains detailed release notes for each version of the Network Traffic Analyzer.

## Current Release

### [v0.7.0 - Export & Filtering](RELEASE_v0.7.0.md)
**Released:** August 11, 2026
**Status:** ✅ Current Release

**Features:**
- Pcap file export with `--output` flag
- Alert export in JSON, CSV, and Markdown formats
- Advanced filtering engine with expression syntax
- 77 new tests (213 total)

## Release History

| Version | Date | Title | Features | Tests | Status |
|---------|------|-------|----------|-------|--------|
| [v0.7.0](RELEASE_v0.7.0.md) | 2026-08-11 | Export & Filtering | Pcap export, alert export, filtering | 213 | ✅ Current |
| v0.6.0 | 2026-08-10 | Anomaly Detection | Port scans, traffic spikes, failed connections | 173 | Released |
| v0.5.0 | 2026-08-09 | Terminal Dashboard | Real-time dashboard, live visualization | 158 | Released |
| v0.4.0 | 2026-08-08 | Statistics Engine | Traffic stats, top talkers, flows | 141 | Released |
| v0.3.0 | 2026-08-07 | Protocol Parsing | Multi-protocol parser, DNS, HTTP | 104 | Released |
| v0.2.0 | 2026-08-06 | Packet Capture | Live capture, pcap reading, BPF | 26 | Released |
| v0.1.0 | 2026-08-05 | Initial Release | Project scaffolding, testing setup | 2 | Released |

## Release Notes Format

Each release note includes:
- **Release Highlights** - Key features and improvements
- **New Features** - Detailed feature descriptions with examples
- **Technical Metrics** - Code statistics, test coverage, quality metrics
- **Getting Started** - Quick start examples
- **Documentation** - Links to relevant documentation
- **Migration Guide** - Upgrade instructions and breaking changes
- **Use Cases** - Real-world usage examples
- **Known Limitations** - Current constraints and future enhancements

## Related Documentation

- [Changelog](../../CHANGELOG.md) - Complete version history
- [Phase Summaries](../phase-summaries/) - Detailed implementation summaries
- [Project Status](../PROJECT_STATUS.md) - Current project status
- [Architecture](../ARCHITECTURE.md) - System architecture

## Version Naming

This project follows [Semantic Versioning](https://semver.org/):
- **MAJOR.MINOR.PATCH**
- **MAJOR** - Incompatible API changes
- **MINOR** - New functionality (backward compatible)
- **PATCH** - Bug fixes (backward compatible)

Current version: **0.7.0** (Minor release)
