# Contributing to Network Traffic Analyzer

Thank you for your interest in contributing! This document provides guidelines and instructions for development.

## Development Setup

### Prerequisites
- Python 3.9 or higher
- Git
- Root/administrator privileges (for packet capture testing)

### Initial Setup

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd network-traffic-analyzer
   ```

2. **Create and activate virtual environment**
   ```bash
   python3 -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Install pre-commit hooks**
   ```bash
   pre-commit install
   ```

## Development Workflow

### Feature Branch Workflow

1. **Create a feature branch**
   ```bash
   git checkout -b feature/your-feature-name
   # or for phases:
   git checkout -b phase-N-description
   ```

2. **Make changes and commit incrementally**
   ```bash
   git add <files>
   git commit -m "feat: add feature description"
   ```

3. **Run tests and checks before pushing**
   ```bash
   pytest
   black .
   ruff check .
   ```

4. **Merge to main when complete**
   ```bash
   git checkout main
   git merge feature/your-feature-name
   ```

### Commit Message Convention

Follow [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` New feature
- `fix:` Bug fix
- `docs:` Documentation changes
- `test:` Test additions or modifications
- `chore:` Build process or auxiliary tool changes
- `refactor:` Code change that neither fixes a bug nor adds a feature
- `perf:` Performance improvement
- `style:` Code style changes (formatting, missing semicolons, etc.)

Examples:
```
feat: add TCP packet parsing
fix: handle malformed DNS responses
docs: update README with usage examples
test: add unit tests for port scan detection
```

## Code Quality Standards

### Code Style
- Follow PEP 8
- Maximum line length: 100 characters
- Use type hints for all function signatures
- Add docstrings to all public functions and classes

### Type Hints
```python
def parse_packet(raw_bytes: bytes, timestamp: float) -> PacketEvent:
    """Parse raw packet bytes into a PacketEvent.
    
    Args:
        raw_bytes: Raw packet data
        timestamp: Packet capture timestamp
        
    Returns:
        Parsed PacketEvent object
        
    Raises:
        PacketParseError: If packet is malformed
    """
    ...
```

### Documentation
- Write clear, concise docstrings
- Update README.md when adding new features
- Update ARCHITECTURE.md for design changes
- Update CHANGELOG.md for all user-facing changes

## Testing

### Running Tests
```bash
# Run all tests
pytest

# Run with coverage report
pytest --cov=. --cov-report=html

# Run specific test file
pytest tests/test_parser.py

# Run specific test
pytest tests/test_parser.py::test_parse_tcp_packet
```

### Writing Tests
- Place tests in the `tests/` directory
- Name test files `test_*.py`
- Name test functions `test_*`
- Use fixtures for common setup
- Aim for >80% coverage on core logic

Example test structure:
```python
import pytest
from capture.parser import parse_tcp_packet

def test_parse_tcp_packet():
    """Test TCP packet parsing with valid input."""
    raw_bytes = b"..."  # Known TCP packet bytes
    result = parse_tcp_packet(raw_bytes)
    
    assert result.protocol == "TCP"
    assert result.src_port == 80
    assert result.dst_port == 12345
```

### Test Fixtures
Use pre-recorded .pcap files in `tests/fixtures/` for integration tests:
```python
import pytest
from pathlib import Path

@pytest.fixture
def sample_pcap():
    return Path(__file__).parent / "fixtures" / "sample.pcap"

def test_capture_from_file(sample_pcap):
    packets = capture_from_pcap(sample_pcap)
    assert len(packets) > 0
```

## Pre-commit Hooks

Pre-commit hooks run automatically on `git commit` to ensure code quality:
- Trailing whitespace removal
- End-of-file fixer
- YAML/JSON/TOML validation
- Black formatting
- Ruff linting

To run manually:
```bash
pre-commit run --all-files
```

## Project Structure

```
network-traffic-analyzer/
├── capture/           # Packet capture and parsing
├── analysis/          # Statistics and anomaly detection
├── storage/           # Data persistence
├── api/              # Web API (FastAPI)
├── dashboard/        # UI (terminal and web)
├── config/           # Configuration files
├── tests/            # Test suite
│   └── fixtures/     # Test .pcap files and data
├── docs/             # Additional documentation
├── README.md         # Project overview
├── ARCHITECTURE.md   # Design documentation
├── CHANGELOG.md      # Version history
├── CONTRIBUTING.md   # This file
├── pyproject.toml    # Project metadata and tool config
└── requirements.txt  # Python dependencies
```

## Pull Request Process

1. Ensure all tests pass
2. Update documentation as needed
3. Add entry to CHANGELOG.md
4. Ensure code follows style guidelines
5. Create detailed PR description explaining changes

## Questions or Issues?

- Check existing documentation (README, ARCHITECTURE)
- Search existing issues
- Create a new issue with detailed description

## License

By contributing, you agree that your contributions will be licensed under the same license as the project.
