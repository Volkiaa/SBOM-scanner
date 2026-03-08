"""NuGet lockfile parsers for packages.lock.json and project.assets.json.

Supports:
- packages.lock.json with dependency types (Direct/Transitive/Project)
- project.assets.json for projects without lock files
- Multiple target frameworks
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class ParseError(Exception):
    """Exception raised when parsing a lockfile fails."""

    pass


@dataclass
class Component:
    """Represents a dependency component extracted from a NuGet lockfile.

    Attributes:
        name: Package ID
        version: Package version
        ecosystem: Package ecosystem (always "nuget" for this parser)
        purl: Package URL in pkg:nuget/{packageId}@{version} format
        dependency_type: Type of dependency (Direct, Transitive, Project)
        target_framework: Target framework for this dependency (e.g., net6.0)
        content_hash: Content hash for integrity verification
        requested_version: Version range requested (if Direct dependency)
        dependencies: List of dependency package names
        is_project_reference: Whether this is a project reference
    """

    name: str
    version: str
    ecosystem: str = "nuget"
    purl: str = ""
    dependency_type: str = "Transitive"  # Direct, Transitive, Project
    target_framework: str | None = None
    content_hash: str | None = None
    requested_version: str | None = None
    dependencies: list[str] = field(default_factory=list)
    is_project_reference: bool = False

    def __post_init__(self) -> None:
        """Generate purl if not provided."""
        if not self.purl:
            self.purl = f"pkg:nuget/{self.name}@{self.version}"


def _generate_purl(name: str, version: str) -> str:
    """Generate a package URL for NuGet packages.

    Args:
        name: Package ID
        version: Package version

    Returns:
        PURL string in format pkg:nuget/{packageId}@{version}
    """
    return f"pkg:nuget/{name}@{version}"


def parse_packages_lock(lockfile_path: Path) -> list[Component]:
    """Parse a packages.lock.json file and extract dependency components.

    Handles multiple target frameworks and dependency types (Direct/Transitive/Project).

    Args:
        lockfile_path: Path to packages.lock.json file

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
        raise ParseError(
            f"Failed to parse packages.lock.json: Invalid JSON at line {e.lineno}"
        )

    components: list[Component] = []
    seen_packages: dict[tuple[str, str], Component] = {}

    # Get dependencies section for all target frameworks
    dependencies = data.get("dependencies", {})

    for target_framework, packages in dependencies.items():
        for package_id, package_data in packages.items():
            dep_type = package_data.get("type", "Transitive")

            # Get version: "resolved" for packages, or from dependencies dict for Project refs
            version = package_data.get("resolved", "")
            if not version and dep_type == "Project":
                # Project references don't have resolved version in packages.lock.json
                # Use a placeholder version for project references
                version = "0.0.0"
            if not version:
                # Skip packages without any version
                continue

            content_hash = package_data.get("contentHash")
            requested = package_data.get("requested")

            # Get nested dependencies
            nested_deps = list(package_data.get("dependencies", {}).keys())

            # Create unique key for deduplication across target frameworks
            pkg_key = (package_id, version)

            if pkg_key in seen_packages:
                # Update existing component with additional target framework
                existing = seen_packages[pkg_key]
                if target_framework not in (existing.target_framework or ""):
                    if existing.target_framework:
                        existing.target_framework += f", {target_framework}"
                    else:
                        existing.target_framework = target_framework
                # Merge dependencies
                for dep in nested_deps:
                    if dep not in existing.dependencies:
                        existing.dependencies.append(dep)
            else:
                component = Component(
                    name=package_id,
                    version=version,
                    purl=_generate_purl(package_id, version),
                    dependency_type=dep_type,
                    target_framework=target_framework,
                    content_hash=content_hash,
                    requested_version=requested,
                    dependencies=nested_deps,
                    is_project_reference=(dep_type == "Project"),
                )
                components.append(component)
                seen_packages[pkg_key] = component

    return components


def parse_project_assets(assets_path: Path) -> list[Component]:
    """Parse a project.assets.json file and extract dependency components.

    Used for projects without packages.lock.json.

    Args:
        assets_path: Path to project.assets.json file

    Returns:
        List of Component objects representing dependencies

    Raises:
        FileNotFoundError: If file doesn't exist
        ParseError: If JSON is malformed or invalid format
    """
    if not assets_path.exists():
        raise FileNotFoundError(f"Assets file not found: {assets_path}")

    try:
        with open(assets_path, encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        raise ParseError(
            f"Failed to parse project.assets.json: Invalid JSON at line {e.lineno}"
        )

    components: list[Component] = []
    seen_packages: set[tuple[str, str]] = set()

    # Get targets section - this contains all resolved dependencies
    targets = data.get("targets", {})

    # Get libraries section for additional metadata
    libraries = data.get("libraries", {})

    for target_framework, packages in targets.items():
        for package_key, package_data in packages.items():
            # Package key format: "PackageId/Version"
            if "/" not in package_key:
                continue

            parts = package_key.split("/")
            package_id = parts[0]
            version = parts[1]

            # Skip duplicates across target frameworks
            pkg_key = (package_id, version)
            if pkg_key in seen_packages:
                continue
            seen_packages.add(pkg_key)

            # Determine dependency type based on projectFileDependencyGroups
            dependency_type = _determine_dependency_type(
                data, target_framework, package_id
            )

            # Get nested dependencies
            nested_deps = list(package_data.get("dependencies", {}).keys())

            # Get content hash from libraries section
            lib_data = libraries.get(package_key, {})
            content_hash = lib_data.get("sha512")

            # Determine if this is a project reference
            pkg_type = package_data.get("type", "package")
            is_project = pkg_type == "project"

            component = Component(
                name=package_id,
                version=version,
                purl=_generate_purl(package_id, version),
                dependency_type="Project" if is_project else dependency_type,
                target_framework=target_framework,
                content_hash=content_hash,
                dependencies=nested_deps,
                is_project_reference=is_project,
            )
            components.append(component)

    return components


def _determine_dependency_type(
    assets_data: dict[str, Any], target_framework: str, package_id: str
) -> str:
    """Determine if a package is a direct or transitive dependency.

    Args:
        assets_data: The parsed project.assets.json data
        target_framework: Target framework moniker
        package_id: Package ID

    Returns:
        "Direct" or "Transitive"
    """
    project_groups = assets_data.get("projectFileDependencyGroups", {})
    direct_deps = project_groups.get(target_framework, [])

    # Parse dependency entries like "AutoMapper >= 12.0.1"
    for dep in direct_deps:
        dep_name = dep.split()[0] if " " in dep else dep
        if dep_name.lower() == package_id.lower():
            return "Direct"

    return "Transitive"


def find_nuget_projects(scan_path: Path) -> list[Path]:
    """Find all NuGet lock files and asset files in a directory.

    Args:
        scan_path: Directory to scan

    Returns:
        List of paths to packages.lock.json or project.assets.json files
    """
    lockfiles: list[Path] = []

    if not scan_path.is_dir():
        return lockfiles

    for path in scan_path.rglob("packages.lock.json"):
        lockfiles.append(path)

    # Only include project.assets.json if no packages.lock.json in same directory
    for assets_path in scan_path.rglob("project.assets.json"):
        # Check if there's a packages.lock.json in the same directory
        parent_dir = assets_path.parent
        if not (parent_dir / "packages.lock.json").exists():
            lockfiles.append(assets_path)

    return lockfiles


def parse_nuget_project(lockfile_path: Path) -> list[Component]:
    """Parse a NuGet lockfile (packages.lock.json or project.assets.json).

    Args:
        lockfile_path: Path to the lockfile

    Returns:
        List of Component objects

    Raises:
        FileNotFoundError: If file doesn't exist
        ParseError: If file format is invalid
    """
    if not lockfile_path.exists():
        raise FileNotFoundError(f"Lockfile not found: {lockfile_path}")

    filename = lockfile_path.name.lower()

    if filename == "packages.lock.json":
        return parse_packages_lock(lockfile_path)
    elif filename == "project.assets.json":
        return parse_project_assets(lockfile_path)
    else:
        raise ParseError(f"Unknown NuGet lockfile format: {filename}")


def aggregate_solution_dependencies(
    project_paths: list[Path],
) -> tuple[list[Component], dict[str, Any]]:
    """Aggregate dependencies from multiple NuGet projects in a solution.

    Args:
        project_paths: List of paths to lockfiles or project directories

    Returns:
        Tuple of (list of unique components, metadata dict)
    """
    all_components: list[Component] = []
    all_packages: dict[tuple[str, str], Component] = {}
    metadata: dict[str, Any] = {
        "project_count": 0,
        "projects": [],
        "target_frameworks": set(),
    }

    for project_path in project_paths:
        if project_path.is_dir():
            # Find lockfiles in the directory
            lockfiles = find_nuget_projects(project_path)
        else:
            lockfiles = [project_path]

        for lockfile in lockfiles:
            try:
                components = parse_nuget_project(lockfile)
                metadata["project_count"] += 1
                metadata["projects"].append(str(lockfile))

                for component in components:
                    pkg_key = (component.name, component.version)
                    if pkg_key in all_packages:
                        # Merge target frameworks
                        existing = all_packages[pkg_key]
                        if component.target_framework:
                            if existing.target_framework:
                                if component.target_framework not in existing.target_framework:
                                    existing.target_framework += f", {component.target_framework}"
                            else:
                                existing.target_framework = component.target_framework
                        metadata["target_frameworks"].add(component.target_framework)
                    else:
                        all_packages[pkg_key] = component
                        all_components.append(component)
                        if component.target_framework:
                            metadata["target_frameworks"].add(component.target_framework)
            except (ParseError, FileNotFoundError) as e:
                # Log warning and continue
                metadata.setdefault("errors", []).append(str(e))

    # Convert set to list for JSON serialization
    metadata["target_frameworks"] = sorted(
        tf for tf in metadata["target_frameworks"] if tf
    )

    return all_components, metadata
