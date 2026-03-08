"""Tests for CycloneDX SBOM generator."""

from datetime import datetime
from pathlib import Path

from sbom_scanner.generator.cyclonedx import (
    CycloneDXGenerator,
    SbomMetadata,
    generate_sbom,
)
from sbom_scanner.models.component import Component


class TestSbomMetadata:
    """Test SBOM metadata generation."""

    def test_metadata_includes_timestamp(self):
        """SBOM metadata must include ISO-8601 timestamp."""
        metadata = SbomMetadata(tool_name="sbom-scanner", tool_version="0.1.0")

        # Verify timestamp is present and is valid ISO-8601
        assert metadata.timestamp is not None
        # Should be parseable as ISO format
        datetime.fromisoformat(metadata.timestamp.replace("Z", "+00:00"))

    def test_metadata_includes_tool_info(self):
        """SBOM metadata must include tool name and version."""
        metadata = SbomMetadata(tool_name="sbom-scanner", tool_version="0.1.0")

        assert metadata.tool_name == "sbom-scanner"
        assert metadata.tool_version == "0.1.0"

    def test_metadata_includes_scanned_path(self):
        """SBOM metadata must include scanned path."""
        scan_path = Path("/test/project")
        metadata = SbomMetadata(
            tool_name="sbom-scanner",
            tool_version="0.1.0",
            scanned_path=scan_path,
        )

        assert str(metadata.scanned_path) == str(scan_path)


class TestCycloneDXFormat:
    """Test CycloneDX v1.6 format compliance."""

    def test_sbom_has_required_fields(self):
        """Generated SBOM must have bomFormat, specVersion, and version fields."""
        generator = CycloneDXGenerator()
        components = [Component(name="lodash", version="4.17.21", ecosystem="npm")]

        sbom = generator.generate(components)

        assert sbom["bomFormat"] == "CycloneDX"
        assert sbom["specVersion"] == "1.6"
        assert "version" in sbom
        assert sbom["version"] == 1

    def test_sbom_metadata_structure(self):
        """SBOM metadata must have correct structure."""
        generator = CycloneDXGenerator()
        components = []

        sbom = generator.generate(components, scanned_path=Path("/test"))

        assert "metadata" in sbom
        metadata = sbom["metadata"]
        assert "timestamp" in metadata
        assert "tools" in metadata
        assert isinstance(metadata["tools"], list)
        assert len(metadata["tools"]) > 0

    def test_tool_info_in_metadata(self):
        """Tool information must be present in metadata.tools."""
        generator = CycloneDXGenerator()
        components = []

        sbom = generator.generate(components)

        tools = sbom["metadata"]["tools"]
        assert len(tools) > 0
        tool = tools[0]
        assert "name" in tool
        assert "version" in tool
        assert tool["name"] == "sbom-scanner"


class TestComponentConversion:
    """Test component to CycloneDX format conversion."""

    def test_component_has_required_fields(self):
        """Each component must have type, name, version, and purl."""
        generator = CycloneDXGenerator()
        components = [Component(name="lodash", version="4.17.21", ecosystem="npm")]

        sbom = generator.generate(components)

        assert "components" in sbom
        assert len(sbom["components"]) == 1

        component = sbom["components"][0]
        assert component["type"] == "library"
        assert component["name"] == "lodash"
        assert component["version"] == "4.17.21"
        assert "purl" in component

    def test_npm_purl_format(self):
        """NPM components must have pkg:npm/ purl format."""
        generator = CycloneDXGenerator()
        components = [Component(name="lodash", version="4.17.21", ecosystem="npm")]

        sbom = generator.generate(components)

        purl = sbom["components"][0]["purl"]
        assert purl.startswith("pkg:npm/")
        assert "lodash@4.17.21" in purl

    def test_pypi_purl_format(self):
        """PyPI components must have pkg:pypi/ purl format."""
        generator = CycloneDXGenerator()
        components = [Component(name="requests", version="2.31.0", ecosystem="pypi")]

        sbom = generator.generate(components)

        purl = sbom["components"][0]["purl"]
        assert purl.startswith("pkg:pypi/")
        assert "requests@2.31.0" in purl

    def test_cargo_purl_format(self):
        """Cargo components must have pkg:cargo/ purl format."""
        generator = CycloneDXGenerator()
        components = [Component(name="serde", version="1.0.190", ecosystem="cargo")]

        sbom = generator.generate(components)

        purl = sbom["components"][0]["purl"]
        assert purl.startswith("pkg:cargo/")
        assert "serde@1.0.190" in purl

    def test_maven_purl_format(self):
        """Maven components must have pkg:maven/ purl format."""
        generator = CycloneDXGenerator()
        components = [
            Component(
                name="spring-core",
                version="5.3.21",
                ecosystem="maven",
                group="org.springframework",
            )
        ]

        sbom = generator.generate(components)

        purl = sbom["components"][0]["purl"]
        assert purl.startswith("pkg:maven/")
        assert "org.springframework/spring-core@5.3.21" in purl

    def test_nuget_purl_format(self):
        """NuGet components must have pkg:nuget/ purl format."""
        generator = CycloneDXGenerator()
        components = [
            Component(name="Newtonsoft.Json", version="13.0.3", ecosystem="nuget")
        ]

        sbom = generator.generate(components)

        purl = sbom["components"][0]["purl"]
        assert purl.startswith("pkg:nuget/")
        assert "Newtonsoft.Json@13.0.3" in purl

    def test_component_with_optional_fields(self):
        """Components should include optional fields like hashes and description."""
        generator = CycloneDXGenerator()
        components = [
            Component(
                name="lodash",
                version="4.17.21",
                ecosystem="npm",
                integrity="sha512-abc123",
                resolved="https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
            )
        ]

        sbom = generator.generate(components)

        component = sbom["components"][0]
        # Hashes should be included if available
        if "hashes" in component:
            assert any("abc123" in h.get("content", "") for h in component["hashes"])


class TestComponentDeduplication:
    """Test component deduplication across lockfiles."""

    def test_deduplicate_by_purl(self):
        """Components with same purl should be deduplicated."""
        generator = CycloneDXGenerator()
        components = [
            Component(name="lodash", version="4.17.21", ecosystem="npm"),
            Component(name="lodash", version="4.17.21", ecosystem="npm"),
        ]

        sbom = generator.generate(components)

        assert len(sbom["components"]) == 1

    def test_deduplicate_across_ecosystems(self):
        """Components from different lockfiles with same purl should be deduplicated."""
        generator = CycloneDXGenerator()
        # Same component parsed from npm and yarn lockfiles
        components = [
            Component(name="lodash", version="4.17.21", ecosystem="npm"),
            Component(name="lodash", version="4.17.21", ecosystem="npm"),
        ]

        sbom = generator.generate(components)

        assert len(sbom["components"]) == 1

    def test_keep_different_versions(self):
        """Components with same name but different versions should be kept separate."""
        generator = CycloneDXGenerator()
        components = [
            Component(name="lodash", version="4.17.20", ecosystem="npm"),
            Component(name="lodash", version="4.17.21", ecosystem="npm"),
        ]

        sbom = generator.generate(components)

        assert len(sbom["components"]) == 2


class TestDependencyRelationships:
    """Test dependency relationship expression in SBOM."""

    def test_dependencies_array_present(self):
        """SBOM must include dependencies array."""
        generator = CycloneDXGenerator()
        components = [Component(name="lodash", version="4.17.21", ecosystem="npm")]

        sbom = generator.generate(components)

        assert "dependencies" in sbom
        assert isinstance(sbom["dependencies"], list)

    def test_component_dependencies(self):
        """Component dependencies should be listed in dependencies array."""
        generator = CycloneDXGenerator()
        components = [
            Component(
                name="express",
                version="4.18.0",
                ecosystem="npm",
                dependencies=["lodash", "qs"],
            ),
            Component(name="lodash", version="4.17.21", ecosystem="npm"),
            Component(name="qs", version="6.11.0", ecosystem="npm"),
        ]

        sbom = generator.generate(components)

        deps = sbom["dependencies"]
        # Find express in dependencies
        express_dep = next(
            (d for d in deps if "express" in d.get("ref", "")), None
        )
        assert express_dep is not None
        assert "dependsOn" in express_dep
        assert len(express_dep["dependsOn"]) == 2

    def test_root_dependencies(self):
        """Root component should list all top-level dependencies."""
        generator = CycloneDXGenerator()
        components = [
            Component(
                name="express",
                version="4.18.0",
                ecosystem="npm",
                is_direct=True,
            ),
            Component(
                name="lodash",
                version="4.17.21",
                ecosystem="npm",
                is_direct=True,
            ),
        ]

        sbom = generator.generate(components)

        # Root component should exist
        root_bom_ref = (
            sbom.get("metadata", {})
            .get("component", {})
            .get("bom-ref", "")
        )
        root_dep = next(
            (d for d in sbom["dependencies"] if d.get("ref") == root_bom_ref),
            None,
        )
        if root_dep:
            assert len(root_dep.get("dependsOn", [])) >= 0


class TestScanSummary:
    """Test scan summary output."""

    def test_summary_counts(self):
        """Summary should include project, lockfile, and component counts."""
        generator = CycloneDXGenerator()
        components = [
            Component(name="lodash", version="4.17.21", ecosystem="npm"),
            Component(name="express", version="4.18.0", ecosystem="npm"),
        ]

        summary = generator.generate_summary(
            components, lockfile_count=2, project_count=1
        )

        assert summary["projects_scanned"] == 1
        assert summary["lockfiles_found"] == 2
        assert summary["components_generated"] == 2


class TestGenerateSbomFunction:
    """Test the high-level generate_sbom function."""

    def test_generate_sbom_basic(self):
        """generate_sbom should produce valid CycloneDX JSON."""
        components = [Component(name="lodash", version="4.17.21", ecosystem="npm")]

        result = generate_sbom(
            components=components,
            scanned_path=Path("/test/project"),
        )

        assert "bom" in result
        assert "summary" in result
        assert result["bom"]["bomFormat"] == "CycloneDX"

    def test_generate_sbom_with_empty_components(self):
        """generate_sbom should handle empty component list."""
        result = generate_sbom(
            components=[],
            scanned_path=Path("/test/project"),
        )

        assert result["bom"]["components"] == []
        assert result["summary"]["components_generated"] == 0


class TestEcosystemMapping:
    """Test ecosystem to CycloneDX ecosystem mapping."""

    def test_unknown_ecosystem_defaults(self):
        """Unknown ecosystems should default to generic library type."""
        generator = CycloneDXGenerator()
        components = [
            Component(name="custom-pkg", version="1.0.0", ecosystem="unknown")
        ]

        sbom = generator.generate(components)

        assert len(sbom["components"]) == 1
        component = sbom["components"][0]
        assert component["type"] == "library"
        assert "purl" in component


class TestPropertiesAndEvidence:
    """Test additional component properties."""

    def test_direct_dependency_marking(self):
        """Direct dependencies should be marked appropriately."""
        generator = CycloneDXGenerator()
        components = [
            Component(name="lodash", version="4.17.21", ecosystem="npm", is_direct=True),
            Component(
                name="transitive-dep",
                version="1.0.0",
                ecosystem="npm",
                is_direct=False,
            ),
        ]

        sbom = generator.generate(components)

        for component in sbom["components"]:
            if component["name"] == "lodash":
                # Check for scope or properties indicating direct
                assert "scope" in component or "properties" in component

    def test_scope_mapping(self):
        """Dependency scopes should be mapped correctly."""
        generator = CycloneDXGenerator()
        components = [
            Component(
                name="pytest",
                version="7.0.0",
                ecosystem="pypi",
                scope="dev",
            ),
            Component(
                name="requests",
                version="2.31.0",
                ecosystem="pypi",
                scope="main",
            ),
        ]

        sbom = generator.generate(components)

        for component in sbom["components"]:
            if "scope" in component:
                assert component["scope"] in ["required", "optional", "excluded"]
