# CycloneDX Generator

## Overview

The CycloneDX generator creates valid CycloneDX v1.6 SBOMs from dependency components extracted from various lockfile parsers.

## Usage

### Basic Usage

```python
from sbom_scanner.generator.cyclonedx import generate_sbom
from sbom_scanner.models.component import Component
from pathlib import Path

components = [
    Component(name="lodash", version="4.17.21", ecosystem="npm"),
    Component(name="requests", version="2.31.0", ecosystem="pypi"),
]

result = generate_sbom(
    components=components,
    scanned_path=Path("/path/to/project"),
    lockfile_count=2,
    project_count=1,
)

# Access the SBOM
sbom = result["bom"]  # Dict containing CycloneDX v1.6 JSON
summary = result["summary"]  # Dict with scan summary
```

### Using the Generator Directly

```python
from sbom_scanner.generator.cyclonedx import CycloneDXGenerator
from sbom_scanner.models.component import Component

generator = CycloneDXGenerator()

components = [Component(name="express", version="4.18.0", ecosystem="npm")]

sbom = generator.generate(components, scanned_path=Path("/project"))

# Convert to JSON
json_output = generator.to_json(sbom)
```

### Converting Parser Components

```python
from sbom_scanner.models.component import Component
from sbom_scanner.parsers.npm import parse_package_lock

# Parse lockfile
npm_components = parse_package_lock(Path("package-lock.json"))

# Convert to unified components
unified = [Component.from_parser_component(c) for c in npm_components]
```

## SBOM Structure

Generated SBOMs include:

- **bomFormat**: "CycloneDX"
- **specVersion**: "1.6"
- **version**: 1
- **metadata**: Timestamp, tool info, scanned path
- **components**: Array of library components with purls
- **dependencies**: Dependency graph relationships

## Component Properties

Components include properties for additional metadata:

- `sbom-scanner:ecosystem` - Package ecosystem (npm, pypi, cargo, maven, nuget)
- `sbom-scanner:isDirect` - Whether this is a direct dependency
- `sbom-scanner:isTransitive` - Whether this is a transitive dependency
- `sbom-scanner:isWorkspace` - Whether this is a workspace package
- `sbom-scanner:isUnpinned` - Whether version is not pinned
- `sbom-scanner:source` - Source for cargo packages
- `sbom-scanner:targetFramework` - Target framework for NuGet

## CLI Integration

```bash
# Generate SBOM to stdout
sbom-scanner

# Save to file
sbom-scanner --output sbom.json

# Scan specific path
sbom-scanner --path /path/to/project
```

## PURL Format

Components generate PURLs in these formats:

- npm: `pkg:npm/{name}@{version}`
- pypi: `pkg:pypi/{name}@{version}`
- cargo: `pkg:cargo/{name}@{version}`
- maven: `pkg:maven/{group}/{artifact}@{version}`
- nuget: `pkg:nuget/{name}@{version}`
