"""CycloneDX v1.6 SBOM generator.

This module generates valid CycloneDX v1.6 SBOMs in JSON format.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sbom_scanner import __version__ as tool_version
from sbom_scanner.models.component import Component


@dataclass
class SbomMetadata:
    """Metadata for SBOM generation.

    Attributes:
        tool_name: Name of the tool generating the SBOM
        tool_version: Version of the tool
        scanned_path: Path that was scanned
        timestamp: ISO-8601 timestamp of generation
    """

    tool_name: str = "sbom-scanner"
    tool_version: str = tool_version
    scanned_path: Path | None = None
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        """Convert metadata to dictionary format.

        Returns:
            Dictionary representation of metadata.
        """
        result: dict[str, Any] = {
            "timestamp": self.timestamp,
            "tools": [
                {
                    "name": self.tool_name,
                    "version": self.tool_version,
                }
            ],
        }

        if self.scanned_path:
            result["component"] = {
                "type": "application",
                "name": str(self.scanned_path.name or self.scanned_path),
                "bom-ref": f"pkg:application/{self.scanned_path.name or 'root'}",
            }

        return result


class CycloneDXGenerator:
    """Generator for CycloneDX v1.6 SBOMs.

    This class generates valid CycloneDX v1.6 SBOMs from a list of components.
    It handles deduplication, dependency relationships, and proper formatting.
    """

    SUPPORTED_ECOSYSTEMS = {
        "npm": "npm",
        "pypi": "pypi",
        "cargo": "cargo",
        "maven": "maven",
        "nuget": "nuget",
    }

    def __init__(self) -> None:
        """Initialize the generator."""
        self.components: list[Component] = []
        self.metadata: SbomMetadata | None = None

    def generate(
        self,
        components: list[Component],
        scanned_path: Path | None = None,
        tool_name: str = "sbom-scanner",
    ) -> dict[str, Any]:
        """Generate a CycloneDX v1.6 SBOM.

        Args:
            components: List of components to include in SBOM
            scanned_path: Path that was scanned
            tool_name: Name of the tool generating the SBOM

        Returns:
            Dictionary representing the CycloneDX SBOM
        """
        # Deduplicate components by purl
        deduplicated = self._deduplicate_components(components)
        self.components = deduplicated

        # Create metadata
        self.metadata = SbomMetadata(
            tool_name=tool_name,
            tool_version=tool_version,
            scanned_path=scanned_path,
        )

        # Build the SBOM structure
        sbom: dict[str, Any] = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": self.metadata.to_dict(),
            "components": self._convert_components(deduplicated),
            "dependencies": self._build_dependencies(deduplicated),
        }

        # Add root component reference if scanned_path is provided
        if scanned_path and sbom["metadata"].get("component"):
            root_ref = sbom["metadata"]["component"]["bom-ref"]
            # Root dependencies are all direct dependencies
            root_deps = [
                c.get_bom_ref()
                for c in deduplicated
                if c.is_direct or not c.dependencies
            ]
            sbom["dependencies"].insert(0, {
                "ref": root_ref,
                "dependsOn": root_deps,
            })

        return sbom

    def _deduplicate_components(self, components: list[Component]) -> list[Component]:
        """Deduplicate components by purl.

        When multiple components have the same purl, keep the first one
        but merge any additional information.

        Args:
            components: List of components

        Returns:
            Deduplicated list of components
        """
        seen: dict[str, Component] = {}

        for component in components:
            purl = component.get_bom_ref()
            if purl in seen:
                # Merge additional information into existing component
                existing = seen[purl]
                if not existing.integrity and component.integrity:
                    existing.integrity = component.integrity
                if not existing.checksum and component.checksum:
                    existing.checksum = component.checksum
                if not existing.content_hash and component.content_hash:
                    existing.content_hash = component.content_hash
                # Merge dependencies
                for dep in component.dependencies:
                    if dep not in existing.dependencies:
                        existing.dependencies.append(dep)
            else:
                seen[purl] = component

        return list(seen.values())

    def _convert_components(self, components: list[Component]) -> list[dict[str, Any]]:
        """Convert components to CycloneDX format.

        Args:
            components: List of components

        Returns:
            List of component dictionaries in CycloneDX format
        """
        result: list[dict[str, Any]] = []

        for component in components:
            cyclone_component = self._convert_single_component(component)
            if cyclone_component:
                result.append(cyclone_component)

        return result

    def _convert_single_component(self, component: Component) -> dict[str, Any] | None:
        """Convert a single component to CycloneDX format.

        Args:
            component: Component to convert

        Returns:
            Component dictionary or None if invalid
        """
        if not component.name:
            return None

        # Build component
        result: dict[str, Any] = {
            "type": "library",
            "name": component.name,
            "purl": component.get_bom_ref(),
        }

        if component.version:
            result["version"] = component.version

        if component.group:
            result["group"] = component.group

        # Add hashes if available
        hashes = self._build_hashes(component)
        if hashes:
            result["hashes"] = hashes

        # Add scope if applicable
        scope = self._map_scope(component)
        if scope:
            result["scope"] = scope

        # Add properties for additional metadata
        properties = self._build_properties(component)
        if properties:
            result["properties"] = properties

        return result

    def _build_hashes(self, component: Component) -> list[dict[str, str]]:
        """Build hashes array for component.

        Args:
            component: Component

        Returns:
            List of hash dictionaries
        """
        hashes: list[dict[str, str]] = []

        # Add integrity hash (usually SHA-512 or SHA-1 for npm)
        if component.integrity:
            alg, content = self._parse_integrity(component.integrity)
            if alg and content:
                hashes.append({"alg": alg, "content": content})

        # Add checksum for Cargo
        if component.checksum:
            hashes.append({"alg": "SHA-256", "content": component.checksum.lower()})

        # Add content hash for NuGet
        if component.content_hash:
            hashes.append({"alg": "SHA-512", "content": component.content_hash.lower()})

        # Add any additional hashes
        for h in component.hashes:
            if h and h not in [component.integrity, component.checksum, component.content_hash]:
                # Try to determine algorithm from length
                alg = self._detect_hash_algorithm(h)
                hashes.append({"alg": alg, "content": h.lower()})

        return hashes

    def _parse_integrity(self, integrity: str) -> tuple[str | None, str | None]:
        """Parse integrity string to extract algorithm and content.

        Args:
            integrity: Integrity string (e.g., "sha512-abc123...")

        Returns:
            Tuple of (algorithm, content) or (None, None) if invalid
        """
        if not integrity:
            return None, None

        if integrity.startswith("sha512-"):
            return "SHA-512", integrity[7:]
        elif integrity.startswith("sha384-"):
            return "SHA-384", integrity[7:]
        elif integrity.startswith("sha256-"):
            return "SHA-256", integrity[7:]
        elif integrity.startswith("sha1-"):
            return "SHA-1", integrity[5:]
        elif integrity.startswith("sha-"):
            return "SHA-1", integrity[4:]
        else:
            # Try to detect from length
            return self._detect_hash_algorithm(integrity), integrity

    def _detect_hash_algorithm(self, hash_value: str) -> str:
        """Detect hash algorithm from hash value length.

        Args:
            hash_value: Hash string

        Returns:
            Algorithm name
        """
        length = len(hash_value)
        if length == 128:  # 512 bits
            return "SHA-512"
        elif length == 96:  # 384 bits
            return "SHA-384"
        elif length == 64:  # 256 bits
            return "SHA-256"
        elif length == 40:  # 160 bits
            return "SHA-1"
        elif length == 32:  # 128 bits
            return "MD5"
        else:
            return "SHA-256"  # Default

    def _map_scope(self, component: Component) -> str | None:
        """Map component scope to CycloneDX scope.

        Args:
            component: Component

        Returns:
            CycloneDX scope or None
        """
        scope_map = {
            "compile": "required",
            "runtime": "required",
            "test": "excluded",
            "provided": "optional",
            "dev": "excluded",
            "develop": "excluded",
            "main": "required",
        }

        scope = component.scope.lower() if component.scope else ""

        if scope in scope_map:
            return scope_map[scope]

        if component.is_dev_dependency:
            return "excluded"

        if component.category in ["dev", "develop"]:
            return "excluded"

        if component.is_optional:
            return "optional"

        return None

    def _build_properties(self, component: Component) -> list[dict[str, str]]:
        """Build properties array for component.

        Args:
            component: Component

        Returns:
            List of property dictionaries
        """
        properties: list[dict[str, str]] = []

        if component.is_direct:
            properties.append({"name": "sbom-scanner:isDirect", "value": "true"})

        if component.is_transitive:
            properties.append({"name": "sbom-scanner:isTransitive", "value": "true"})

        if component.is_workspace:
            properties.append({"name": "sbom-scanner:isWorkspace", "value": "true"})

        if component.ecosystem:
            properties.append({"name": "sbom-scanner:ecosystem", "value": component.ecosystem})

        if component.target_framework:
            properties.append({
                "name": "sbom-scanner:targetFramework",
                "value": component.target_framework,
            })

        if component.dependency_type:
            properties.append({
                "name": "sbom-scanner:dependencyType",
                "value": component.dependency_type,
            })

        if component.is_project_reference:
            properties.append({
                "name": "sbom-scanner:isProjectReference",
                "value": "true",
            })

        if component.is_unpinned:
            properties.append({"name": "sbom-scanner:isUnpinned", "value": "true"})

        if component.version_specifier:
            properties.append({
                "name": "sbom-scanner:versionSpecifier",
                "value": component.version_specifier,
            })

        if component.source:
            properties.append({"name": "sbom-scanner:source", "value": component.source})

        return properties

    def _build_dependencies(self, components: list[Component]) -> list[dict[str, Any]]:
        """Build dependencies array.

        Args:
            components: List of components

        Returns:
            List of dependency dictionaries
        """
        dependencies: list[dict[str, Any]] = []

        # Build a map of component names/purls for lookup
        component_map: dict[str, Component] = {}
        for c in components:
            component_map[c.name] = c
            component_map[c.get_bom_ref()] = c
            # Also map by ecosystem-qualified name
            if c.ecosystem:
                component_map[f"{c.ecosystem}:{c.name}"] = c

        for component in components:
            bom_ref = component.get_bom_ref()

            # Build dependsOn list
            depends_on: list[str] = []
            for dep_name in component.dependencies:
                # Try to find the dependency in our components
                if dep_name in component_map:
                    depends_on.append(component_map[dep_name].get_bom_ref())
                elif f"{component.ecosystem}:{dep_name}" in component_map:
                    depends_on.append(component_map[f"{component.ecosystem}:{dep_name}"].get_bom_ref())

            if depends_on or component.dependencies:
                dependencies.append({
                    "ref": bom_ref,
                    "dependsOn": depends_on,
                })
            else:
                # Component with no dependencies still needs an entry
                dependencies.append({
                    "ref": bom_ref,
                    "dependsOn": [],
                })

        return dependencies

    def generate_summary(
        self,
        components: list[Component],
        lockfile_count: int = 0,
        project_count: int = 0,
    ) -> dict[str, Any]:
        """Generate a scan summary.

        Args:
            components: List of components
            lockfile_count: Number of lockfiles found
            project_count: Number of projects scanned

        Returns:
            Summary dictionary
        """
        # Deduplicate for accurate count
        unique_components = self._deduplicate_components(components)

        # Count by ecosystem
        ecosystem_counts: dict[str, int] = {}
        for c in unique_components:
            eco = c.ecosystem or "unknown"
            ecosystem_counts[eco] = ecosystem_counts.get(eco, 0) + 1

        return {
            "projects_scanned": project_count,
            "lockfiles_found": lockfile_count,
            "components_generated": len(unique_components),
            "ecosystem_breakdown": ecosystem_counts,
        }

    def to_json(self, sbom: dict[str, Any], indent: int = 2) -> str:
        """Convert SBOM to JSON string.

        Args:
            sbom: SBOM dictionary
            indent: JSON indentation level

        Returns:
            JSON string
        """
        return json.dumps(sbom, indent=indent, default=str)


def generate_sbom(
    components: list[Component],
    scanned_path: Path | None = None,
    lockfile_count: int = 0,
    project_count: int = 0,
) -> dict[str, Any]:
    """Generate a CycloneDX v1.6 SBOM with summary.

    This is a convenience function that creates a generator and returns
    both the SBOM and a summary.

    Args:
        components: List of components from all lockfiles
        scanned_path: Path that was scanned
        lockfile_count: Number of lockfiles found
        project_count: Number of projects scanned

    Returns:
        Dictionary with "bom" and "summary" keys
    """
    generator = CycloneDXGenerator()

    bom = generator.generate(
        components=components,
        scanned_path=scanned_path,
    )

    summary = generator.generate_summary(
        components=components,
        lockfile_count=lockfile_count,
        project_count=project_count,
    )

    return {
        "bom": bom,
        "summary": summary,
    }
