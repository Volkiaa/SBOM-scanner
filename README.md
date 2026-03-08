# SBOM Scanner

A Python CLI tool that scans repositories for dependency lockfiles, generates CycloneDX v1.6 SBOMs, queries OSV.dev for vulnerabilities, and produces actionable Markdown reports.

## Features

- **Multi-ecosystem support**: npm, pip, Cargo, Maven/Gradle, NuGet
- **CycloneDX v1.6 SBOM generation**
- **OSV.dev vulnerability correlation**
- **SQLite caching** for vulnerability data
- **Markdown report generation**

## Quick Start

### Using Docker

```bash
# Build the Docker image
docker build -t sbom-scanner .

# Run scanner on current directory
docker run --rm -v $(pwd):/scan sbom-scanner

# Show help
docker run --rm sbom-scanner --help
```

### Local Installation

```bash
# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install in development mode
pip install -e ".[dev]"

# Run tests
pytest tests/ -v

# Run scanner
sbom-scanner --help
```

## Usage

```bash
# Scan current directory
sbom-scanner

# Scan specific path
sbom-scanner --path /path/to/project

# Specify output file
sbom-scanner --output sbom.json

# Show version
sbom-scanner --version
```

## Project Structure

```
src/sbom_scanner/
├── __init__.py
├── cli.py           # CLI argument parsing
├── scanner.py       # Main orchestration
├── parsers/         # Lockfile parsers
├── osv/             # OSV API client
├── models/          # Data models
├── generator/       # Output generation
└── scorer/          # Severity scoring
```

## License

MIT License
