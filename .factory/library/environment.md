# Environment

Environment variables, external dependencies, and setup notes.

**What belongs here:** Env vars, external API keys/services, dependency quirks, platform-specific notes.
**What does NOT belong here:** Service ports/commands (use `.factory/services.yaml`).

---

## External Dependencies

### OSV.dev API
- **URL**: https://api.osv.dev/v1/query
- **Authentication**: None required (public API)
- **Rate Limits**: Generous, but implement exponential backoff for 429 responses
- **Documentation**: https://google.github.io/osv.dev/api/

### CycloneDX Schema
- **Version**: 1.6
- **Schema**: https://cyclonedx.org/schema/bom-1.6.schema.json
- **Validation**: Use cyclonedx-python-lib or JSON schema validation

## Environment Variables

None required for basic operation.

Optional:
- `SBOM_CACHE_DIR`: Override default cache location (~/.sbom/)
- `SBOM_CACHE_TTL`: Cache entry TTL in hours (default: 24)

## Python Dependencies

Required:
- `toml` or `tomli` - TOML parsing for Cargo.lock and poetry.lock
- `requests` or `httpx` - HTTP client for OSV API
- `packaging` - Version comparison (PEP 440, SEMVER)

Development:
- `pytest` - Testing framework
- `pytest-cov` - Coverage reporting
- `mypy` - Type checking
- `ruff` - Linting

## Platform Notes

### Linux
- No special requirements

### macOS
- No special requirements

### Windows
- Use WSL2 for best compatibility
- Path handling may need adjustment for Windows-style paths

## Docker

Base image: `python:3.12-slim`

Docker usage:
```bash
# Build
docker build -t sbom-scanner .

# Run on current directory
docker run --rm -v $(pwd):/scan sbom-scanner /scan

# Run with output file
docker run --rm -v $(pwd):/scan sbom-scanner /scan --output /scan/sbom.json
```
