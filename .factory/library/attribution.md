# Transitive Vulnerability Attribution

## Overview

The attribution module provides functionality to trace dependency paths from root
to vulnerable packages, showing how transitive vulnerabilities are introduced.

## Usage

```python
from sbom_scanner.generator.attribution import AttributionTracer
from sbom_scanner.models.component import Component

# Create components with dependency relationships
components = [
    Component(name="lodash", version="4.17.20", ecosystem="npm", is_transitive=True),
    Component(name="body-parser", version="1.20.0", ecosystem="npm", is_transitive=True, dependencies=["lodash"]),
    Component(name="express", version="4.18.0", ecosystem="npm", is_direct=True, dependencies=["body-parser"]),
]

# Create tracer and get attribution
tracer = AttributionTracer(components)
path = tracer.get_path_for_component("lodash")

print(path.format_via())  # "via express > body-parser"
print(path.format_full_path())  # "express > body-parser > lodash@4.17.20"
```

## Key Classes

### DependencyPath

Represents a dependency path from root to a target package.

**Properties:**
- `is_direct`: True if no intermediate nodes (direct dependency)
- `is_transitive`: True if has intermediate nodes
- `depth`: Number of hops from root to target

**Methods:**
- `format_via()`: Format as "via express > body-parser"
- `format_full_path()`: Format as "express > body-parser > lodash@4.17.20"
- `format_with_versions()`: Include version info for all nodes

### AttributionTracer

Main class for building and caching dependency attribution paths.

**Methods:**
- `get_path_for_component(package_name)`: Get path for specific package
- `get_attribution_string(package_name)`: Get human-readable attribution
- `build_all_paths()`: Build paths for all components
- `get_components_by_depth()`: Group components by dependency depth

## Report Integration

The report generator uses attribution automatically:

```python
from sbom_scanner.generator.report import ReportGenerator

generator = ReportGenerator()
report = generator.generate(
    scanned_path=path,
    components=components,
    vulnerabilities=vulnerabilities,
)
```

The report will show:
- Direct dependencies: "**Dependency Type:** Direct"
- Transitive dependencies: "**Via:** via express > body-parser"

## Notes

- Components' `dependencies` field lists child packages (what this component depends on)
- The tracer builds a reverse graph to find parent relationships
- Uses BFS to find the shortest path when multiple paths exist
- Results are cached for performance
