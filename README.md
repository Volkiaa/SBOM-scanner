# SBOM Scanner

A CLI tool that scans repositories for dependency lockfiles, generates CycloneDX v1.6 SBOMs, queries OSV.dev for vulnerabilities, and produces actionable Markdown reports.

## Quick Start

### Standalone Executable (Recommended)

```bash
# Download or build the executable (15MB single file)
./sbom-scan --help

# Scan a project with both SBOM and vulnerability report
./sbom-scan /path/to/project --formats json,md --output scan

# Generates:
# - scan.json (SBOM in CycloneDX v1.6 format)
# - scan.md (Vulnerability report with remediation guidance)
```

### Docker

```bash
# Build the Docker image
docker build -t sbom-scanner .

# Scan with both outputs
docker run --rm \
  -v $(pwd):/output \
  -v /path/to/project:/scan \
  sbom-scanner \
  --path /scan \
  --output /output/scan.json \
  --formats json,md
```

### Local Installation

```bash
# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install in development mode
pip install -e ".[dev]"

# Run scanner
sbom-scanner --help
```

## Usage

### Basic Scanning

```bash
# Scan current directory (outputs SBOM to stdout)
sbom-scan

# Scan specific path
sbom-scan /path/to/project

# Output SBOM to file
sbom-scan /path --output sbom.json
```

### Output Formats

```bash
# SBOM only (JSON)
sbom-scan /path --formats json --output sbom

# Vulnerability report only (Markdown)
sbom-scan /path --formats md --output report

# Both formats
sbom-scan /path --formats json,md --output scan
# Creates: scan.json, scan.md
```

### Vulnerability Scanning

```bash
# Full vulnerability scan
sbom-scan /project --formats json,md --output scan

# Filter by minimum severity
sbom-scan /project --formats md --min-severity high

# Include transitive dependencies
sbom-scan /project --include-transitive --formats json,md
```

### Cache Management

```bash
# Show cache statistics
sbom-scan --cache-stats

# Clear vulnerability cache
sbom-scan --clear-cache
```

### CLI Reference

```
Positional Arguments:
  path                  Project directory to scan

Options:
  -p, --path PATH       Project directory (default: current directory)
  -o, --output PATH     Output file base name (default: stdout for JSON)
  --formats FORMATS     Output formats: json, md, or both (default: json)
  --include-transitive  Include transitive dependencies
  --vulnerability-report  Generate vulnerability report (same as --formats md)
  --min-severity LEVEL  Filter by severity: critical/high/medium/low/none
  --cache-stats         Show cache statistics
  --clear-cache         Clear vulnerability cache
  --version             Show version
  --help                Show help message
```

## Output Files

### SBOM (JSON)

CycloneDX v1.6 format with:
- Component list with purl identifiers
- Dependency relationships
- Metadata (timestamp, tool info, scanned path)

### Vulnerability Report (Markdown)

Includes:
- Executive summary with severity counts
- Vulnerabilities grouped by package
- Remediation backlog table
- Ecosystem breakdown
- Clickable links to OSV/NVD advisories

## Supported Ecosystems

| Ecosystem | Lockfiles |
|-----------|-----------|
| npm | package-lock.json, yarn.lock |
| pip | requirements.txt, Pipfile.lock, poetry.lock |
| Cargo | Cargo.lock |
| Maven | pom.xml |
| Gradle | build.gradle, build.gradle.kts, gradle.lockfile |
| NuGet | packages.lock.json, project.assets.json |

## Project Structure

```
src/sbom_scanner/
├── __init__.py
├── cli.py           # CLI argument parsing
├── scanner.py       # Main orchestration
├── parsers/         # Lockfile parsers (npm, pip, cargo, Maven, NuGet)
├── osv/             # OSV API client + SQLite cache
├── models/          # Data models
├── generator/       # CycloneDX SBOM + Markdown report
└── scorer/          # Severity scoring (CVSS)
```

## Building Standalone Executable

### Prerequisites

```bash
pip install -e ".[dev]"  # Includes pyinstaller
```

### Build Command

```bash
# Build single-file executable (15MB)
pyinstaller sbom-scan.spec

# Output: dist/sbom-scan
```

### Cross-Platform Builds

Build on each target platform:

```bash
# Linux (x86_64)
pyinstaller sbom-scan.spec

# macOS (Intel)
pyinstaller sbom-scan.spec --name sbom-scan-darwin-x86_64

# macOS (Apple Silicon)
pyinstaller sbom-scan.spec --name sbom-scan-darwin-arm64

# Windows (native or Wine)
pyinstaller sbom-scan.spec
```

### CI/CD

See `.github/workflows/build.yml` for automated cross-platform builds with GitHub Actions.

## Examples

### Scan npm project with vulnerabilities

```bash
# Scan Express.js
git clone https://github.com/expressjs/express /tmp/express
sbom-scan /tmp/express --formats json,md --output express-scan
```

### Scan Python project

```bash
# Scan Requests library
git clone https://github.com/psf/requests /tmp/requests
sbom-scan /tmp/requests --formats json,md --output requests-scan
```

### CI/CD Integration

```bash
#!/bin/bash
set -e

# Scan and generate report
sbom-scan . --formats json,md --output security-scan

# Fail if critical vulnerabilities found
if grep -q "CRITICAL" security-scan.md; then
    echo "Critical vulnerabilities found!"
    exit 1
fi
```

## License

MIT License
