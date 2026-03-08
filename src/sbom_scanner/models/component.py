"""Unified component model for SBOM generation.

This module provides a unified Component class that can represent
dependencies from any ecosystem (npm, pip, cargo, maven, nuget).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Component:
    """Represents a dependency component from any ecosystem.

    This unified model supports all ecosystems and provides a consistent
    interface for SBOM generation.

    Attributes:
        name: Package name (artifactId for Maven)
        version: Package version
        ecosystem: Package ecosystem (npm, pypi, cargo, maven, nuget)
        purl: Package URL in standard format
        group: Group/organization (for Maven: groupId)
        scope: Dependency scope (compile, runtime, test, provided, dev, main, etc.)
        is_direct: Whether this is a direct dependency
        is_transitive: Whether this is a transitive dependency
        dependencies: List of dependency package names/purls
        integrity: Optional integrity hash (SHA-512, SHA-1, etc.)
        resolved: Optional resolved URL
        is_workspace: Whether this is a workspace package
        is_dev_dependency: Whether this is a development dependency
        is_optional: Whether this is an optional dependency
        category: Dependency category (main, dev, etc.)
        hashes: List of available hashes
        extras: List of package extras (Python only)
        environment_marker: PEP 508 environment marker (Python only)
        source: Package source (registry, git, path) for Cargo
        checksum: Checksum hash for Cargo
        dependency_type: Type for NuGet (Direct, Transitive, Project)
        target_framework: Target framework for NuGet
        content_hash: Content hash for NuGet
        requested_version: Version range requested (NuGet)
        is_project_reference: Whether this is a project reference (NuGet)
        is_unpinned: Whether version is not pinned (requirements.txt)
        version_specifier: Version specifier string (requirements.txt)
        type: Artifact type (jar, pom, etc. for Maven)
    """

    # Required fields
    name: str
    version: str | None = None
    ecosystem: str = ""
    purl: str = ""

    # Optional fields
    group: str = ""
    scope: str = ""
    is_direct: bool = False
    is_transitive: bool = False
    dependencies: list[str] = field(default_factory=list)
    integrity: str | None = None
    resolved: str | None = None
    is_workspace: bool = False
    is_dev_dependency: bool = False
    is_optional: bool = False
    category: str = ""
    hashes: list[str] = field(default_factory=list)
    extras: list[str] = field(default_factory=list)
    environment_marker: str | None = None
    source: str | None = None
    checksum: str | None = None
    dependency_type: str = ""  # Direct, Transitive, Project (NuGet)
    target_framework: str | None = None
    content_hash: str | None = None
    requested_version: str | None = None
    is_project_reference: bool = False
    is_unpinned: bool = False
    version_specifier: str | None = None
    type: str = "jar"  # For Maven

    def __post_init__(self) -> None:
        """Generate purl if not provided."""
        if not self.purl:
            self.purl = self.generate_purl()

    def generate_purl(self) -> str:
        """Generate a package URL based on ecosystem.

        Returns:
            PURL string in the appropriate format for the ecosystem.
        """
        if not self.version:
            # PURL without version
            if self.ecosystem == "maven" and self.group:
                return f"pkg:maven/{self.group}/{self.name}"
            elif self.ecosystem:
                return f"pkg:{self.ecosystem}/{self.name}"
            return f"pkg:generic/{self.name}"

        # PURL with version
        if self.ecosystem == "maven" and self.group:
            return f"pkg:maven/{self.group}/{self.name}@{self.version}"
        elif self.ecosystem:
            return f"pkg:{self.ecosystem}/{self.name}@{self.version}"
        return f"pkg:generic/{self.name}@{self.version}"

    def get_bom_ref(self) -> str:
        """Get a unique BOM reference for this component.

        Returns:
            Unique identifier string for the component.
        """
        return self.purl

    def to_dict(self) -> dict[str, Any]:
        """Convert component to dictionary.

        Returns:
            Dictionary representation of the component.
        """
        result: dict[str, Any] = {
            "name": self.name,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "purl": self.purl,
        }

        if self.group:
            result["group"] = self.group
        if self.scope:
            result["scope"] = self.scope
        if self.dependencies:
            result["dependencies"] = self.dependencies
        if self.integrity:
            result["integrity"] = self.integrity
        if self.checksum:
            result["checksum"] = self.checksum
        if self.content_hash:
            result["content_hash"] = self.content_hash
        if self.target_framework:
            result["target_framework"] = self.target_framework

        return result

    @classmethod
    def from_parser_component(cls, parser_component: Any) -> "Component":
        """Create a unified Component from any parser-specific component.

        Args:
            parser_component: Component from a parser (npm, pip, cargo, java, nuget).

        Returns:
            Unified Component instance.
        """
        # Extract common attributes
        kwargs: dict[str, Any] = {
            "name": getattr(parser_component, "name", ""),
            "version": getattr(parser_component, "version", None),
            "ecosystem": getattr(parser_component, "ecosystem", ""),
            "purl": getattr(parser_component, "purl", ""),
            "dependencies": list(getattr(parser_component, "dependencies", [])),
            "integrity": getattr(parser_component, "integrity", None),
            "resolved": getattr(parser_component, "resolved", None),
            "is_direct": getattr(parser_component, "is_direct", False),
            "is_workspace": getattr(parser_component, "is_workspace", False),
        }

        # Extract ecosystem-specific attributes
        if hasattr(parser_component, "group"):
            kwargs["group"] = parser_component.group
        if hasattr(parser_component, "scope"):
            kwargs["scope"] = parser_component.scope
        if hasattr(parser_component, "is_transitive"):
            kwargs["is_transitive"] = parser_component.is_transitive
        if hasattr(parser_component, "is_dev_dependency"):
            kwargs["is_dev_dependency"] = parser_component.is_dev_dependency
        if hasattr(parser_component, "is_optional"):
            kwargs["is_optional"] = parser_component.is_optional
        if hasattr(parser_component, "category"):
            kwargs["category"] = parser_component.category
        if hasattr(parser_component, "hashes"):
            kwargs["hashes"] = list(parser_component.hashes)
        if hasattr(parser_component, "extras"):
            kwargs["extras"] = list(parser_component.extras)
        if hasattr(parser_component, "environment_marker"):
            kwargs["environment_marker"] = parser_component.environment_marker
        if hasattr(parser_component, "source"):
            kwargs["source"] = parser_component.source
        if hasattr(parser_component, "checksum"):
            kwargs["checksum"] = parser_component.checksum
        if hasattr(parser_component, "dependency_type"):
            kwargs["dependency_type"] = parser_component.dependency_type
        if hasattr(parser_component, "target_framework"):
            kwargs["target_framework"] = parser_component.target_framework
        if hasattr(parser_component, "content_hash"):
            kwargs["content_hash"] = parser_component.content_hash
        if hasattr(parser_component, "requested_version"):
            kwargs["requested_version"] = parser_component.requested_version
        if hasattr(parser_component, "is_project_reference"):
            kwargs["is_project_reference"] = parser_component.is_project_reference
        if hasattr(parser_component, "is_unpinned"):
            kwargs["is_unpinned"] = parser_component.is_unpinned
        if hasattr(parser_component, "version_specifier"):
            kwargs["version_specifier"] = parser_component.version_specifier
        if hasattr(parser_component, "type"):
            kwargs["type"] = parser_component.type

        return cls(**kwargs)
