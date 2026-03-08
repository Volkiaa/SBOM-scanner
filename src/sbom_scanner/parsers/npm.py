"""NPM lockfile parsers for package-lock.json and yarn.lock.

Supports:
- package-lock.json v2 and v3 formats
- yarn.lock v1 (text format) and v2+ (YAML format)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class ParseError(Exception):
    """Exception raised when parsing a lockfile fails."""

    pass


@dataclass
class Component:
    """Represents a dependency component extracted from a lockfile.

    Attributes:
        name: Package name
        version: Package version
        ecosystem: Package ecosystem (always "npm" for this parser)
        purl: Package URL in pkg:npm/{name}@{version} format
        integrity: Optional integrity hash (SHA-512, SHA-1, etc.)
        resolved: Optional resolved URL
        is_direct: Whether this is a direct dependency (from package.json)
        is_transitive: Whether this is a transitive dependency
        dependencies: List of dependency package names
        is_workspace: Whether this is a workspace package
    """

    name: str
    version: str
    ecosystem: str = "npm"
    purl: str = ""
    integrity: str | None = None
    resolved: str | None = None
    is_direct: bool = False
    is_transitive: bool = False
    dependencies: list[str] = field(default_factory=list)
    is_workspace: bool = False

    def __post_init__(self) -> None:
        """Generate purl if not provided."""
        if not self.purl:
            self.purl = f"pkg:npm/{self.name}@{self.version}"


def _generate_purl(name: str, version: str) -> str:
    """Generate a package URL for npm packages.

    Args:
        name: Package name (can include scope like @org/pkg)
        version: Package version

    Returns:
        PURL string in format pkg:npm/{name}@{version}
    """
    return f"pkg:npm/{name}@{version}"


def _extract_integrity(package_data: dict[str, Any]) -> str | None:
    """Extract integrity hash from package data.

    Args:
        package_data: Package entry from lockfile

    Returns:
        Integrity hash string or None
    """
    return package_data.get("integrity")


def _is_direct_dependency(
    package_name: str, root_dependencies: dict[str, Any] | None
) -> bool:
    """Check if a package is a direct dependency.

    Args:
        package_name: Name of the package
        root_dependencies: Dependencies from the root package.json section

    Returns:
        True if direct dependency, False otherwise
    """
    if root_dependencies is None:
        return False

    # Handle scoped packages
    if package_name.startswith("@"):
        return package_name in root_dependencies

    # For regular packages, check if it appears directly
    return package_name in root_dependencies


def parse_package_lock(lockfile_path: Path) -> list[Component]:
    """Parse a package-lock.json file and extract dependency components.

    Supports lockfileVersion 2 and 3 formats.

    Args:
        lockfile_path: Path to package-lock.json file

    Returns:
        List of Component objects representing dependencies

    Raises:
        FileNotFoundError: If lockfile doesn't exist
        ParseError: If JSON is malformed or invalid format
    """
    if not lockfile_path.exists():
        raise FileNotFoundError(f"Lockfile not found: {lockfile_path}")

    try:
        with open(lockfile_path, encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        raise ParseError(f"Failed to parse package-lock.json: Invalid JSON at line {e.lineno}")

    lockfile_version = data.get("lockfileVersion", 1)
    components: list[Component] = []

    # Get root dependencies to identify direct dependencies
    root_deps: dict[str, Any] = {}
    root_packages = data.get("packages", {})
    root_pkg = root_packages.get("", {})
    if root_pkg:
        root_deps.update(root_pkg.get("dependencies", {}))
        root_deps.update(root_pkg.get("devDependencies", {}))

    if lockfile_version >= 3:
        # V3 format: uses "packages" object with node_modules/ prefix
        components = _parse_packages_v3(
            root_packages, root_deps, data.get("dependencies", {})
        )
    elif lockfile_version == 2 and "dependencies" in data:
        # V2 format: uses both "packages" and "dependencies"
        # Prefer packages for metadata, but dependencies for dependency graph
        components = _parse_packages_v2(
            root_packages, data.get("dependencies", {}), root_deps
        )
    elif lockfile_version == 2:
        # V2 format with only packages (rare but possible)
        components = _parse_packages_v3(
            root_packages, root_deps, {}
        )
    else:
        # V1 format: uses "dependencies" object
        components = _parse_dependencies_v1(data.get("dependencies", {}), root_deps)

    return components


def _parse_packages_v3(
    packages: dict[str, Any],
    root_dependencies: dict[str, Any],
    legacy_deps: dict[str, Any],
) -> list[Component]:
    """Parse packages object from lockfileVersion 3 format.

    Args:
        packages: The "packages" object from lockfile
        root_dependencies: Dependencies from root package
        legacy_deps: Legacy "dependencies" object (may contain dependency graph)

    Returns:
        List of Component objects
    """
    components: list[Component] = []
    component_map: dict[str, Component] = {}

    for package_path, package_data in packages.items():
        # Skip the root package ("") and workspace links
        if package_path == "":
            continue

        # Handle workspace links
        if package_data.get("link"):
            # This is a workspace link, find the actual package
            resolved = package_data.get("resolved", "")
            if resolved and resolved in packages:
                workspace_data = packages[resolved]
                name = workspace_data.get("name", resolved.split("/")[-1])
                version = workspace_data.get("version", "0.0.0")
                component = Component(
                    name=name,
                    version=version,
                    purl=_generate_purl(name, version),
                    is_workspace=True,
                    dependencies=list(workspace_data.get("dependencies", {}).keys()),
                )
                components.append(component)
                component_map[name] = component
            continue

        # Skip packages without version (likely incomplete entries)
        if "version" not in package_data:
            continue

        # Extract package name from node_modules/ path
        if package_path.startswith("node_modules/"):
            name = package_path[13:]  # Remove "node_modules/" prefix
        else:
            name = package_data.get("name", package_path.split("/")[-1])

        version = package_data["version"]
        is_direct = _is_direct_dependency(name, root_dependencies)

        # Get dependencies
        deps = list(package_data.get("dependencies", {}).keys())
        deps.extend(package_data.get("devDependencies", {}).keys())
        deps.extend(package_data.get("peerDependencies", {}).keys())

        component = Component(
            name=name,
            version=version,
            purl=_generate_purl(name, version),
            integrity=_extract_integrity(package_data),
            resolved=package_data.get("resolved"),
            is_direct=is_direct,
            dependencies=deps,
        )
        components.append(component)
        component_map[name] = component

    # Update transitive status based on dependency graph
    # If a package is not a direct dependency, mark it as transitive
    for component in components:
        if not component.is_direct and not component.is_workspace:
            component.is_transitive = True
        # Also mark as transitive if it's depended on by a direct dependency
        # but not itself a direct dependency
        if not component.is_direct:
            for other in components:
                if other.is_direct and component.name in other.dependencies:
                    component.is_transitive = True
                    break

    return components


def _parse_packages_v2(
    packages: dict[str, Any],
    legacy_deps: dict[str, Any],
    root_dependencies: dict[str, Any],
) -> list[Component]:
    """Parse packages object from lockfileVersion 2 format.

    Args:
        packages: The "packages" object from lockfile
        legacy_deps: The "dependencies" object (contains dependency graph)
        root_dependencies: Dependencies from root package

    Returns:
        List of Component objects
    """
    components: list[Component] = []
    component_map: dict[str, Component] = {}

    # First, process legacy dependencies to discover all packages and build graph
    processed_deps: set[str] = set()

    def process_legacy_dep(name: str, dep_data: dict[str, Any], is_direct: bool) -> None:
        if name in processed_deps:
            return
        processed_deps.add(name)

        if "version" not in dep_data:
            return

        version = dep_data["version"]
        requires = list(dep_data.get("requires", {}).keys())

        # Look up package data from packages section for richer info
        package_path = f"node_modules/{name}"
        pkg_data = packages.get(package_path, {})

        # Build component
        component = Component(
            name=name,
            version=version,
            purl=_generate_purl(name, version),
            integrity=_extract_integrity(dep_data) or _extract_integrity(pkg_data),
            resolved=dep_data.get("resolved") or pkg_data.get("resolved"),
            is_direct=is_direct,
            is_transitive=not is_direct,
            dependencies=requires,
        )

        if name not in component_map:
            components.append(component)
            component_map[name] = component

        # Process nested dependencies - look up full data from legacy_deps
        for nested_name in dep_data.get("requires", {}).keys():
            if nested_name in legacy_deps and nested_name not in processed_deps:
                process_legacy_dep(nested_name, legacy_deps[nested_name], is_direct=False)

    # Process all legacy deps (both direct and transitive)
    for name, dep_data in legacy_deps.items():
        is_direct = name in root_dependencies
        process_legacy_dep(name, dep_data, is_direct)

    # Also process packages section for any packages not in legacy deps
    for package_path, package_data in packages.items():
        if package_path == "":
            continue

        # Handle workspace links
        if package_data.get("link"):
            resolved = package_data.get("resolved", "")
            if resolved and resolved in packages:
                workspace_data = packages[resolved]
                name = workspace_data.get("name", resolved.split("/")[-1])
                if name not in component_map:
                    version = workspace_data.get("version", "0.0.0")
                    component = Component(
                        name=name,
                        version=version,
                        purl=_generate_purl(name, version),
                        is_workspace=True,
                        dependencies=list(workspace_data.get("dependencies", {}).keys()),
                    )
                    components.append(component)
                    component_map[name] = component
            continue

        if "version" not in package_data:
            continue

        if package_path.startswith("node_modules/"):
            name = package_path[13:]
        else:
            name = package_data.get("name", package_path.split("/")[-1])

        if name in component_map:
            # Update with packages data if richer
            component_map[name].integrity = (
                component_map[name].integrity or _extract_integrity(package_data)
            )
            component_map[name].resolved = (
                component_map[name].resolved or package_data.get("resolved")
            )
            continue

        version = package_data["version"]
        is_direct = name in root_dependencies

        component = Component(
            name=name,
            version=version,
            purl=_generate_purl(name, version),
            integrity=_extract_integrity(package_data),
            resolved=package_data.get("resolved"),
            is_direct=is_direct,
        )
        components.append(component)
        component_map[name] = component

    return components


def _add_dependency_graph_from_legacy(
    components: list[Component],
    legacy_deps: dict[str, Any],
    root_dependencies: dict[str, Any],
) -> None:
    """Add dependency information from legacy dependencies structure.

    Args:
        components: List of components to update
        legacy_deps: The legacy dependencies object
        root_dependencies: Root dependencies to identify direct deps
    """
    component_map = {c.name: c for c in components}

    def process_deps(deps: dict[str, Any], is_direct_parent: bool = False) -> None:
        for name, dep_data in deps.items():
            if name not in component_map:
                # Create component if it exists in legacy but not in packages
                if "version" in dep_data:
                    version = dep_data["version"]
                    component = Component(
                        name=name,
                        version=version,
                        purl=_generate_purl(name, version),
                        integrity=_extract_integrity(dep_data),
                        resolved=dep_data.get("resolved"),
                        is_direct=name in root_dependencies,
                    )
                    components.append(component)
                    component_map[name] = component

            if name in component_map:
                component = component_map[name]
                # Mark as direct if it's in root deps
                if name in root_dependencies:
                    component.is_direct = True

                # Process nested dependencies
                nested_deps = dep_data.get("requires", {})
                if nested_deps:
                    component.dependencies = list(nested_deps.keys())
                    process_deps(nested_deps, is_direct_parent=False)

    process_deps(legacy_deps)


def _parse_dependencies_v1(
    dependencies: dict[str, Any], root_dependencies: dict[str, Any]
) -> list[Component]:
    """Parse dependencies object from lockfileVersion 1 format.

    Args:
        dependencies: The "dependencies" object from lockfile
        root_dependencies: Dependencies from root package

    Returns:
        List of Component objects
    """
    components: list[Component] = []
    processed: set[str] = set()

    def process_dep(
        name: str, dep_data: dict[str, Any], is_direct: bool = False
    ) -> None:
        if name in processed:
            return
        processed.add(name)

        if "version" not in dep_data:
            return

        version = dep_data["version"]
        nested_deps: list[str] = []

        # Get requires (V1 uses "requires" for dependencies)
        requires = dep_data.get("requires", {})
        nested_deps = list(requires.keys())

        component = Component(
            name=name,
            version=version,
            purl=_generate_purl(name, version),
            integrity=_extract_integrity(dep_data),
            resolved=dep_data.get("resolved"),
            is_direct=is_direct,
            dependencies=nested_deps,
        )
        components.append(component)

        # Process nested dependencies
        for nested_name, nested_data in requires.items():
            # Find the actual dependency data in the tree
            if nested_name in dependencies:
                process_dep(nested_name, dependencies[nested_name], is_direct=False)

    # Process all top-level dependencies (direct)
    for name, dep_data in dependencies.items():
        process_dep(name, dep_data, is_direct=True)

    return components


def parse_yarn_lock(lockfile_path: Path) -> list[Component]:
    """Parse a yarn.lock file and extract dependency components.

    Supports both v1 (text format) and v2+ (YAML-like format).

    Args:
        lockfile_path: Path to yarn.lock file

    Returns:
        List of Component objects representing dependencies

    Raises:
        FileNotFoundError: If lockfile doesn't exist
        ParseError: If file is malformed
    """
    if not lockfile_path.exists():
        raise FileNotFoundError(f"Lockfile not found: {lockfile_path}")

    with open(lockfile_path, encoding="utf-8") as f:
        content = f.read()

    # Detect format based on content
    if "__metadata:" in content:
        return _parse_yarn_v2(content)
    else:
        return _parse_yarn_v1(content)


def _parse_yarn_v1(content: str) -> list[Component]:
    """Parse yarn.lock v1 format (text-based).

    Args:
        content: File content

    Returns:
        List of Component objects
    """
    components: list[Component] = []
    seen_packages: set[str] = set()

    # Split into blocks (separated by blank lines)
    blocks = re.split(r"\n\n+", content)

    for block in blocks:
        block = block.strip()
        if not block or block.startswith("#"):
            continue

        # Parse block
        lines = block.split("\n")
        if not lines:
            continue

        # First line contains package name(s) and version spec
        header = lines[0].strip()

        # Extract version
        version_match = re.search(r'version "([^"]+)"', block)
        if not version_match:
            continue
        version = version_match.group(1)

        # Extract resolved URL
        resolved_match = re.search(r'resolved "([^"]+)"', block)
        resolved = resolved_match.group(1) if resolved_match else None

        # Extract integrity
        integrity_match = re.search(r'integrity ([^\s]+)', block)
        integrity = integrity_match.group(1) if integrity_match else None

        # Get dependencies
        deps: list[str] = []
        deps_section = re.search(r'dependencies:\s*\n((?:\s+\w+ "[^"]+"\n?)+)', block)
        if deps_section:
            dep_lines = deps_section.group(1)
            for dep_match in re.finditer(r'(\w+) "[^"]+"', dep_lines):
                deps.append(dep_match.group(1))

        # Extract package name from header
        # Format: "name@^version", "name@~version", "name@>=version", etc.
        # Handle scoped packages: "@scope/name@^version"
        header_match = re.match(r'"?([^@]+)@', header)
        if not header_match:
            continue

        name = header_match.group(1)

        # Create unique key
        pkg_key = f"{name}@{version}"
        if pkg_key in seen_packages:
            continue
        seen_packages.add(pkg_key)

        component = Component(
            name=name,
            version=version,
            purl=_generate_purl(name, version),
            integrity=integrity,
            resolved=resolved,
            is_direct=False,  # Yarn lock doesn't distinguish direct vs transitive easily
            dependencies=deps,
        )
        components.append(component)

    return components


def _parse_yarn_v2(content: str) -> list[Component]:
    """Parse yarn.lock v2+ format (YAML-like).

    Args:
        content: File content

    Returns:
        List of Component objects
    """
    components: list[Component] = []
    seen_packages: set[str] = set()

    # Split into entries by looking for package headers
    # Pattern: "name@npm:...": followed by indented content
    entry_pattern = r'^"([^"]+)@npm:[^"]+":\s*\n((?:^  .*\n?)*)'

    for match in re.finditer(entry_pattern, content, re.MULTILINE):
        name = match.group(1)
        block = match.group(2)

        # Extract version from "version: X.Y.Z" line
        version_match = re.search(r'^\s+version:\s*(\S+)', block, re.MULTILINE)
        if not version_match:
            continue
        version = version_match.group(1)

        # Extract resolution (resolved URL format: "name@npm:version")
        resolved_match = re.search(r'resolution:\s*"([^"]+)"', block)
        resolved = resolved_match.group(1) if resolved_match else None

        # Extract checksum (integrity)
        checksum_match = re.search(r'checksum:\s*([a-f0-9]+)', block)
        integrity = checksum_match.group(1) if checksum_match else None

        # Get dependencies
        deps: list[str] = []
        deps_match = re.search(r'dependencies:\s*\n((?:\s+\w+:[^\n]*\n?)+)', block)
        if deps_match:
            dep_block = deps_match.group(1)
            for dep_line in re.finditer(r'(\w+):\s*\^?[^\n]+', dep_block):
                deps.append(dep_line.group(1))

        # Create unique key
        pkg_key = f"{name}@{version}"
        if pkg_key in seen_packages:
            continue
        seen_packages.add(pkg_key)

        component = Component(
            name=name,
            version=version,
            purl=_generate_purl(name, version),
            integrity=integrity,
            resolved=resolved,
            is_direct=False,
            dependencies=deps,
        )
        components.append(component)

    return components
