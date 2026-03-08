"""Rust Cargo.lock parser for TOML format.

Supports:
- Cargo.lock v3 format (version 3)
- Workspace lockfiles with multiple crates
- Registry, git, and path sources
- Checksum extraction
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import toml


class ParseError(Exception):
    """Exception raised when parsing a lockfile fails."""

    pass


@dataclass
class Component:
    """Represents a dependency component extracted from a Cargo.lock.

    Attributes:
        name: Package name
        version: Package version
        ecosystem: Package ecosystem (always "cargo" for this parser)
        purl: Package URL in pkg:cargo/{name}@{version} format
        source: Package source (registry, git, or path)
        checksum: Optional checksum hash
        dependencies: List of dependency package names
        is_direct: Whether this is a direct dependency
    """

    name: str
    version: str
    ecosystem: str = "cargo"
    purl: str = ""
    source: str | None = None
    checksum: str | None = None
    dependencies: list[str] = field(default_factory=list)
    is_direct: bool = False

    def __post_init__(self) -> None:
        """Generate purl if not provided."""
        if not self.purl:
            self.purl = f"pkg:cargo/{self.name}@{self.version}"


def _generate_purl(name: str, version: str) -> str:
    """Generate a package URL for Cargo packages.

    Args:
        name: Package name
        version: Package version

    Returns:
        PURL string in format pkg:cargo/{name}@{version}
    """
    return f"pkg:cargo/{name}@{version}"


def parse_cargo_lock(lockfile_path: Path) -> list[Component]:
    """Parse a Cargo.lock file and extract dependency components.

    Supports Cargo.lock v3 format used by Rust 1.38+.
    Handles workspace lockfiles with multiple crates.

    Args:
        lockfile_path: Path to Cargo.lock file

    Returns:
        List of Component objects representing dependencies

    Raises:
        FileNotFoundError: If lockfile doesn't exist
        ParseError: If TOML is malformed or invalid format
    """
    if not lockfile_path.exists():
        raise FileNotFoundError(f"Lockfile not found: {lockfile_path}")

    try:
        with open(lockfile_path, encoding="utf-8") as f:
            content = f.read()
        data = toml.loads(content)
    except toml.TomlDecodeError as e:
        raise ParseError(f"Failed to parse Cargo.lock: Invalid TOML - {e}")

    components: list[Component] = []

    # Get packages array from lockfile
    packages = data.get("package", [])

    if not isinstance(packages, list):
        raise ParseError("Invalid Cargo.lock format: 'package' should be an array")

    # First pass: create all components
    component_map: dict[str, Component] = {}
    for pkg_data in packages:
        component = _parse_cargo_package(pkg_data)
        if component:
            components.append(component)
            # Use name as key for dependency resolution
            component_map[component.name] = component

    # Second pass: determine direct dependencies
    # In Cargo.lock, direct dependencies are those listed in root package dependencies
    # Root packages are those that have dependencies but are not registry/git packages
    # (i.e., local workspace members or the main crate)
    root_dependency_names: set[str] = set()
    root_package_names: set[str] = set()

    # Find root packages (workspace members/local crates) and collect their dependencies
    for component in components:
        # Root packages don't have a source (registry/git/path) or have local path source
        is_root_package = component.source is None or component.source.startswith("path+")
        if is_root_package:
            root_package_names.add(component.name)
            if component.dependencies:
                root_dependency_names.update(component.dependencies)

    # Mark packages as direct if they are root packages or dependencies of root packages
    for component in components:
        if component.name in root_package_names or component.name in root_dependency_names:
            component.is_direct = True

    return components


def _parse_cargo_package(pkg_data: dict[str, Any]) -> Component | None:
    """Parse a single package from Cargo.lock.

    Args:
        pkg_data: Package data dictionary from TOML

    Returns:
        Component object or None if package should be skipped
    """
    name = pkg_data.get("name")
    version = pkg_data.get("version")

    if not name or not version:
        return None

    # Extract source (registry, git, or path)
    source = pkg_data.get("source")

    # Extract checksum
    checksum = pkg_data.get("checksum")

    # Extract dependencies
    dependencies = pkg_data.get("dependencies", [])
    if not isinstance(dependencies, list):
        dependencies = []

    return Component(
        name=name,
        version=version,
        purl=_generate_purl(name, version),
        source=source,
        checksum=checksum,
        dependencies=dependencies,
        is_direct=False,  # Will be determined in second pass
    )


def _extract_source_type(source: str | None) -> str:
    """Extract the source type from a source string.

    Args:
        source: Source URL string from Cargo.lock

    Returns:
        Source type: 'registry', 'git', or 'path'
    """
    if not source:
        return "registry"  # Default assumption

    if source.startswith("git+"):
        return "git"
    elif source.startswith("path+"):
        return "path"
    elif source.startswith("registry+"):
        return "registry"
    else:
        return "registry"
