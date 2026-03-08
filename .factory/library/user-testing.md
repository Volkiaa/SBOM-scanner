# User Testing Guide

Tools, URLs, and setup steps for manual user testing.

---

## Testing Surface

**CLI Tool** - No browser or TUI required

## Tools Required

- **Docker**: For containerized execution
- **curl**: For manual API verification
- **pytest**: For running test suite
- **Text editor**: For reviewing generated SBOM and Markdown reports

## Setup Steps

### 1. Install the Tool
```bash
# Development installation
pip install -e ".[dev]"

# Or build Docker image
docker build -t sbom-scanner .
```

### 2. Test Projects

Clone real open-source projects for testing:

**npm/Node.js:**
```bash
git clone https://github.com/expressjs/express.git
cd express
sbom-scanner .
```

**Python/pip:**
```bash
git clone https://github.com/psf/requests.git
cd requests
sbom-scanner .
```

**Rust/Cargo:**
```bash
git clone https://github.com/BurntSushi/ripgrep.git
cd ripgrep
sbom-scanner .
```

**Java/Maven:**
```bash
git clone https://github.com/spring-projects/spring-boot.git
cd spring-boot
sbom-scanner .
```

**C#/NuGet:**
```bash
git clone https://github.com/dotnet/aspnetcore.git
cd aspnetcore
sbom-scanner .
```

## Test Flows

### Flow 1: Basic npm Scan
```bash
# Scan an npm project
sbom-scanner /path/to/express

# Verify SBOM output
cat sbom.json | python -m json.tool

# Validate against CycloneDX schema
curl -X POST https://api.osv.dev/v1/validate -d @sbom.json
```

**Expected**: SBOM with npm components, valid CycloneDX structure

### Flow 2: Multi-Ecosystem Scan
```bash
# Create test directory with multiple lockfiles
mkdir test-multi
cd test-multi
# Add package-lock.json, requirements.txt, Cargo.lock from test projects

# Scan all ecosystems
sbom-scanner . --output multi-ecosystem-sbom.json
```

**Expected**: Unified SBOM with components from all ecosystems

### Flow 3: Vulnerability Scan
```bash
# Scan project with known vulnerabilities
sbom-scanner /path/to/vulnerable-project

# Run vulnerability correlation
sbom-scanner /path/to/project --vulnerability-report
```

**Expected**: Markdown report with CVE IDs, severity ratings, remediation guidance

### Flow 4: Cached Scan
```bash
# First scan (queries OSV API)
time sbom-scanner /path/to/project --vulnerability-report

# Second scan (uses cache)
time sbom-scanner /path/to/project --vulnerability-report

# Check cache stats
sbom-scanner --cache-stats
```

**Expected**: Second scan completes faster, cache stats show hit rate

### Flow 5: Severity Filtering
```bash
# Show only HIGH and CRITICAL
sbom-scanner /path/to/project --min-severity HIGH --vulnerability-report
```

**Expected**: Report excludes MEDIUM and LOW vulnerabilities

### Flow 6: Transitive Dependencies
```bash
# Direct dependencies only
sbom-scanner /path/to/project --output direct-only.json

# Include transitive
sbom-scanner /path/to/project --include-transitive --output full.json

# Compare component counts
jq '.components | length' direct-only.json
jq '.components | length' full.json
```

**Expected**: Full scan has significantly more components

## Validation Commands

### Validate SBOM Structure
```bash
# Check JSON validity
python -m json.tool sbom.json > /dev/null && echo "Valid JSON"

# Check CycloneDX required fields
jq '{bomFormat, specVersion, version}' sbom.json

# Count components
jq '.components | length' sbom.json
```

### Validate Markdown Report
```bash
# Check file exists and has content
test -s vulnerability-report.md && echo "Report generated"

# Check for key sections
grep -q "Executive Summary" vulnerability-report.md && echo "✓ Summary present"
grep -q "Vulnerabilities by Package" vulnerability-report.md && echo "✓ Vulnerabilities present"
grep -q "Remediation" vulnerability-report.md && echo "✓ Remediation present"
```

### Test OSV API Manually
```bash
# Query for lodash vulnerability
curl -X POST https://api.osv.dev/v1/query \
  -H "Content-Type: application/json" \
  -d '{"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.20"}'
```

**Expected**: JSON response with CVE-2021-23337 and other vulnerabilities

## Known Quirks

- **Large projects**: Initial OSV queries may take 1-2 minutes for projects with 1000+ dependencies
- **Cache location**: Cache is in `~/.sbom/vulnerability_cache.db` - may need cleanup periodically
- **Network requirements**: OSV API requires internet connection; offline mode uses cache only
