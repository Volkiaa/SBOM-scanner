"""Python pip lockfile parsers for requirements.txt, Pipfile.lock, and poetry.lock.

Supports:
- requirements.txt with PEP 508 version specifiers
- Pipfile.lock JSON structure
- poetry.lock TOML structure
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import toml


class ParseError(Exception):
    """Exception raised when parsing a lockfile fails."""

    pass


@dataclass
class Component:
    """Represents a dependency component extracted from a lockfile.

    Attributes:
        name: Package name
        version: Package version (None if unpinned)
        ecosystem: Package ecosystem (always "pypi" for this parser)
        purl: Package URL in pkg:pypi/{name}@{version} format
        extras: List of package extras (e.g., ["security", "socks"])
        environment_marker: PEP 508 environment marker string
        is_direct: Whether this is a direct dependency
        is_dev_dependency: Whether this is a development dependency
        dependencies: List of dependency package names
        integrity: Optional integrity hash
        resolved: Optional resolved URL
        is_unpinned: Whether the version is not pinned exactly
        version_specifier: The version specifier string (e.g., ">=1.0,<2.0")
        is_optional: Whether this is an optional dependency
        category: Dependency category (main, dev, etc.)
        hashes: List of available hashes
    """

    name: str
    version: str | None
    ecosystem: str = "pypi"
    purl: str = ""
    extras: list[str] = field(default_factory=list)
    environment_marker: str | None = None
    is_direct: bool = True
    is_dev_dependency: bool = False
    dependencies: list[str] = field(default_factory=list)
    integrity: str | None = None
    resolved: str | None = None
    is_unpinned: bool = False
    version_specifier: str | None = None
    is_optional: bool = False
    category: str = "main"
    hashes: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        """Generate purl if not provided."""
        if not self.purl:
            if self.version:
                self.purl = f"pkg:pypi/{self.name}@{self.version}"
            else:
                self.purl = f"pkg:pypi/{self.name}"


def _generate_purl(name: str, version: str | None) -> str:
    """Generate a package URL for PyPI packages.

    Args:
        name: Package name
        version: Package version (optional)

    Returns:
        PURL string in format pkg:pypi/{name}@{version} or pkg:pypi/{name}
    """
    if version:
        return f"pkg:pypi/{name}@{version}"
    return f"pkg:pypi/{name}"


# PEP 508 package name pattern (simplified)
# Handles: simple-name, name-with-dashes, name_with_underscores, @scoped/names
_PACKAGE_NAME_PATTERN = re.compile(
    r"^([a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?)"  # Package name
    r"(?:\[([^\]]+)\])?"  # Optional extras in brackets
    r"(?:([<>=!~]+[^;\s]+))?"  # Optional version specifier
    r"(?:;\s*(.+))?"  # Optional environment marker
    r"$"
)

# Pattern for URL-based dependencies
_URL_PATTERN = re.compile(
    r"^(?:https?://|git\+|hg\+|svn\+|bzr\+|file://)"
)

# Pattern for pip options (lines starting with -)
_PIP_OPTION_PATTERN = re.compile(r"^-[a-zA-Z]")


def parse_requirements_txt(lockfile_path: Path) -> list[Component]:
    """Parse a requirements.txt file and extract dependency components.

    Handles PEP 508 version specifiers, extras, and environment markers.

    Args:
        lockfile_path: Path to requirements.txt file

    Returns:
        List of Component objects representing dependencies

    Raises:
        FileNotFoundError: If lockfile doesn't exist
        ParseError: If file is malformed
    """
    if not lockfile_path.exists():
        raise FileNotFoundError(f"Lockfile not found: {lockfile_path}")

    components: list[Component] = []

    with open(lockfile_path, encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()

            # Skip empty lines and comments
            if not line or line.startswith("#"):
                continue

            # Skip pip options (lines starting with -)
            if _PIP_OPTION_PATTERN.match(line):
                continue

            # Skip -r, -c references to other files
            if line.startswith("-r ") or line.startswith("-c "):
                continue

            # Skip editable installs for now
            if line.startswith("-e "):
                continue

            try:
                component = _parse_requirement_line(line)
                if component:
                    components.append(component)
            except ValueError:
                # Log warning but continue parsing
                continue

    return components


def _parse_requirement_line(line: str) -> Component | None:
    """Parse a single requirement line.

    Args:
        line: A single line from requirements.txt

    Returns:
        Component object or None if line should be skipped
    """
    # Skip URL-based dependencies for now (they need special handling)
    if _URL_PATTERN.match(line):
        # Try to extract package name from URL if possible
        # Format: package-name @ https://...
        if " @ " in line:
            parts = line.split(" @ ", 1)
            name = parts[0].strip()
            resolved = parts[1].strip()
            return Component(
                name=name,
                version=None,
                resolved=resolved,
                is_unpinned=True,
            )
        return None

    # Handle package @ URL format
    if " @ " in line:
        parts = line.split(" @ ", 1)
        name_part = parts[0].strip()
        resolved = parts[1].strip()

        # Parse the name part for extras
        name_match = re.match(r"^([a-zA-Z0-9][a-zA-Z0-9._-]*)(?:\[([^\]]+)\])?", name_part)
        if name_match:
            name = name_match.group(1)
            extras_str = name_match.group(2)
            extras = [e.strip() for e in extras_str.split(",")] if extras_str else []

            return Component(
                name=name,
                version=None,
                extras=extras,
                resolved=resolved,
                is_unpinned=True,
            )
        return None

    # Parse standard requirement with PEP 508
    # Split on semicolon for environment markers
    if ";" in line:
        req_part, marker = line.split(";", 1)
        req_part = req_part.strip()
        marker = marker.strip()
    else:
        req_part = line
        marker = None

    # Parse package name, extras, and version specifier
    # Use a more comprehensive regex
    # Pattern: name[extras]version_specifier
    match = re.match(
        r"^([a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?)"  # Package name
        r"(?:\[([^\]]+)\])?"  # Optional extras
        r"(.*)$",  # Remaining (version specifier)
        req_part,
    )

    if not match:
        raise ValueError(f"Could not parse requirement: {line}")

    name = match.group(1)
    extras_str = match.group(2)
    version_spec = match.group(3).strip() if match.group(3) else ""

    # Parse extras
    extras = []
    if extras_str:
        extras = [e.strip() for e in extras_str.split(",")]

    # Parse version specifier
    version = None
    is_unpinned = True

    if version_spec:
        # Check if it's a pinned version (==)
        pinned_match = re.match(r"^==\s*([a-zA-Z0-9._-]+)$", version_spec)
        if pinned_match:
            version = pinned_match.group(1)
            is_unpinned = False
        else:
            # It's a version constraint (>=, <, ~=, etc.)
            is_unpinned = True

    return Component(
        name=name,
        version=version,
        extras=extras,
        environment_marker=marker,
        is_direct=True,
        is_unpinned=is_unpinned,
        version_specifier=version_spec if version_spec else None,
    )


def parse_pipfile_lock(lockfile_path: Path) -> list[Component]:
    """Parse a Pipfile.lock file and extract dependency components.

    Handles both 'default' (production) and 'develop' (development) sections.

    Args:
        lockfile_path: Path to Pipfile.lock file

    Returns:
        List of Component objects representing dependencies

    Raises:
        FileNotFoundError: If lockfile doesn't exist
        ParseError: If JSON is malformed
    """
    if not lockfile_path.exists():
        raise FileNotFoundError(f"Lockfile not found: {lockfile_path}")

    try:
        with open(lockfile_path, encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        raise ParseError(f"Failed to parse Pipfile.lock: Invalid JSON at line {e.lineno}")

    components: list[Component] = []

    # Parse default (production) section
    default_section = data.get("default", {})
    for name, pkg_data in default_section.items():
        component = _parse_pipfile_package(name, pkg_data, is_dev=False)
        if component:
            components.append(component)

    # Parse develop section
    develop_section = data.get("develop", {})
    for name, pkg_data in develop_section.items():
        component = _parse_pipfile_package(name, pkg_data, is_dev=True)
        if component:
            components.append(component)

    return components


def _parse_pipfile_package(
    name: str, pkg_data: dict[str, Any], is_dev: bool
) -> Component | None:
    """Parse a single package from Pipfile.lock.

    Args:
        name: Package name
        pkg_data: Package data dictionary
        is_dev: Whether this is from develop section

    Returns:
        Component object or None if package should be skipped
    """
    if not isinstance(pkg_data, dict):
        return None

    # Extract version (comes with == prefix in Pipfile.lock)
    version_str = pkg_data.get("version", "")
    if version_str.startswith("=="):
        version = version_str[2:]  # Remove == prefix
    else:
        version = version_str

    if not version:
        return None

    # Extract hashes
    hashes = pkg_data.get("hashes", [])

    # Extract environment markers
    marker = pkg_data.get("markers")

    # Get resolved URL if available
    resolved = pkg_data.get("resolved")

    return Component(
        name=name,
        version=version,
        is_direct=True,
        is_dev_dependency=is_dev,
        category="develop" if is_dev else "main",
        environment_marker=marker,
        resolved=resolved,
        hashes=hashes,
    )


def parse_poetry_lock(lockfile_path: Path) -> list[Component]:
    """Parse a poetry.lock file and extract dependency components.

    Parses TOML format with [[package]] entries.

    Args:
        lockfile_path: Path to poetry.lock file

    Returns:
        List of Component objects representing dependencies

    Raises:
        FileNotFoundError: If lockfile doesn't exist
        ParseError: If TOML is malformed
    """
    if not lockfile_path.exists():
        raise FileNotFoundError(f"Lockfile not found: {lockfile_path}")

    try:
        with open(lockfile_path, encoding="utf-8") as f:
            content = f.read()
        data = toml.loads(content)
    except toml.TomlDecodeError as e:
        raise ParseError(f"Failed to parse poetry.lock: Invalid TOML - {e}")

    components: list[Component] = []

    # Get packages array
    packages = data.get("package", [])

    for pkg_data in packages:
        component = _parse_poetry_package(pkg_data)
        if component:
            components.append(component)

    return components


def _parse_poetry_package(pkg_data: dict[str, Any]) -> Component | None:
    """Parse a single package from poetry.lock.

    Args:
        pkg_data: Package data dictionary from TOML

    Returns:
        Component object or None if package should be skipped
    """
    name = pkg_data.get("name")
    version = pkg_data.get("version")

    if not name or not version:
        return None

    # Get category (main, dev, etc.)
    category = pkg_data.get("category", "main")
    is_dev = category == "dev"

    # Get optional flag
    is_optional = pkg_data.get("optional", False)

    # Get dependencies
    deps = pkg_data.get("dependencies", {})
    dep_names = list(deps.keys()) if isinstance(deps, dict) else []

    # Get extras (optional dependencies)
    extras = pkg_data.get("extras", {})
    extra_names = list(extras.keys()) if isinstance(extras, dict) else []

    return Component(
        name=name,
        version=version,
        is_direct=True,
        is_dev_dependency=is_dev,
        category=category,
        is_optional=is_optional,
        dependencies=dep_names,
        extras=extra_names,
    )
