---
name: python-backend-worker
description: Python backend development worker for CLI tool implementation
---

# Python Backend Worker

NOTE: Startup and cleanup are handled by `worker-base`. This skill defines the WORK PROCEDURE.

## When to Use This Skill

This worker handles Python backend implementation features:
- CLI argument parsing and orchestration
- Lockfile parsers (npm, pip, cargo, Maven/Gradle, NuGet)
- OSV API client and caching
- CycloneDX SBOM generation
- Markdown report generation
- Severity scoring

## Work Procedure

### 1. Understand the Feature
- Read the feature description from features.json
- Review expectedBehavior and verificationSteps
- Check preconditions - if not met, return to orchestrator

### 2. Set Up Development Environment
```bash
# Create/activate virtual environment
python3 -m venv venv
source venv/bin/activate

# Install project in editable mode
pip install -e ".[dev]"

# Verify tests run
python -m pytest tests/ -v --tb=short
```

### 3. Write Tests FIRST (Red Phase)
- Create test file in `tests/` directory (e.g., `tests/test_npm_parser.py`)
- Write comprehensive tests covering expectedBehavior
- Run tests - they MUST fail initially (red)
- Example test structure:
```python
import pytest
from pathlib import Path
from sbom_scanner.parsers.npm import parse_package_lock

def test_parse_package_lock_v3():
    """Test parsing package-lock.json v3 format"""
    fixture = Path(__file__).parent / "fixtures" / "package-lock-v3.json"
    components = parse_package_lock(fixture)
    assert len(components) > 0
    assert components[0].purl.startswith("pkg:npm/")
```

### 4. Implement the Feature (Green Phase)
- Write minimal implementation to make tests pass
- Follow existing code style and patterns
- Add type hints to all functions
- Add docstrings to public functions and classes
- Run tests until all pass (green)

### 5. Verify Implementation
Run verificationSteps from the feature:
```bash
# Run feature-specific tests
python -m pytest tests/test_<feature>.py -v

# Run manual verification if specified
# e.g., docker run sbom-scanner --help
```

### 6. Run Full Test Suite
```bash
# Ensure no regressions
python -m pytest tests/ -v --tb=short

# Type checking (if configured)
mypy src/sbom_scanner/

# Linting (if configured)
ruff check src/ tests/
```

### 7. Manual Verification (if required)
For parser features:
- Clone a real project with the target lockfile type
- Run scanner on the project
- Verify SBOM output contains expected components
- Verify no errors or warnings for valid lockfiles

For CLI features:
- Test all flags and combinations
- Verify error messages for invalid inputs
- Check exit codes match expected values

For report generation:
- Generate report with real vulnerability data
- Verify Markdown renders correctly
- Check all sections are present (summary, vulnerabilities, remediation)

### 8. Commit and Handoff
- Commit all changes (tests, implementation, fixtures)
- Ensure test suite passes
- Prepare handoff with specific details

## Example Handoff

```json
{
  "salientSummary": "Implemented npm lockfile parser for package-lock.json v2/v3 and yarn.lock v1/v2+. Wrote 12 passing tests covering all formats, edge cases, and error conditions. Manually verified on Express.js project (450 dependencies).",
  "whatWasImplemented": "Created src/sbom_scanner/parsers/npm.py with parse_package_lock() and parse_yarn_lock() functions. Handles package-lock.json v2 (nested dependencies) and v3 (packages object with node_modules/ prefix), yarn.lock v1 (text format) and v2+ (YAML). Extracts name, version, integrity hashes, and builds dependency graph. Returns list of Component objects with purl in pkg:npm/ format.",
  "whatWasLeftUndone": "",
  "verification": {
    "commandsRun": [
      {
        "command": "python -m pytest tests/test_npm_parser.py -v",
        "exitCode": 0,
        "observation": "12 passed in 0.34s"
      },
      {
        "command": "python -m pytest tests/ -v --tb=short",
        "exitCode": 0,
        "observation": "45 passed (all tests, no regressions)"
      }
    ],
    "interactiveChecks": [
      {
        "action": "Cloned expressjs/express repo and ran scanner on it",
        "observed": "SBOM generated with 450 npm components, including transitive dependencies. All components have valid purl format."
      },
      {
        "action": "Tested error handling with malformed package-lock.json",
        "observed": "Clear error message: 'Failed to parse package-lock.json: Invalid JSON at line 15', exit code 1"
      }
    ]
  },
  "tests": {
    "added": [
      {
        "file": "tests/test_npm_parser.py",
        "cases": [
          {"name": "test_parse_package_lock_v3", "verifies": "Parses v3 format with packages object"},
          {"name": "test_parse_package_lock_v2", "verifies": "Parses v2 format with nested dependencies"},
          {"name": "test_parse_yarn_lock_v1", "verifies": "Parses yarn.lock v1 text format"},
          {"name": "test_parse_yarn_lock_v2", "verifies": "Parses yarn.lock v2+ YAML format"},
          {"name": "test_extract_integrity_hash", "verifies": "Extracts SHA-512 integrity hashes"},
          {"name": "test_direct_vs_transitive", "verifies": "Distinguishes direct from transitive dependencies"},
          {"name": "test_workspace_packages", "verifies": "Handles npm workspace packages"},
          {"name": "test_empty_lockfile", "verifies": "Returns empty list for lockfile with no dependencies"},
          {"name": "test_missing_version", "verifies": "Skips packages without version field with warning"},
          {"name": "test_malformed_json", "verifies": "Raises ParseError with clear message for invalid JSON"},
          {"name": "test_purl_format", "verifies": "Generates valid pkg:npm/ purl for all components"},
          {"name": "test_deeply_nested", "verifies": "Handles 10+ levels of transitive dependencies"}
        ]
      }
    ]
  },
  "discoveredIssues": []
}
```

## When to Return to Orchestrator

Return to orchestrator when:
- **Missing precondition**: A required API, data model, or parser doesn't exist yet
- **Ambiguous requirements**: Feature description is unclear or contradictory
- **Blocking test failures**: Existing tests fail preventing new work
- **Dependency conflicts**: New implementation conflicts with existing code in unexpected ways
- **Performance issues**: Implementation works but is too slow (>5 seconds for 1000 packages)
- **OSV API issues**: Rate limiting, unavailability, or unexpected response formats

Do NOT return for:
- Minor stylistic choices (use existing patterns)
- Test failures you can fix
- Missing fixtures (create them)
