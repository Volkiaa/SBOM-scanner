"""Tests for NuGet lockfile parsers (packages.lock.json and project.assets.json)."""

from pathlib import Path

import pytest

from sbom_scanner.parsers.nuget import (
    Component,
    ParseError,
    aggregate_solution_dependencies,
    find_nuget_projects,
    parse_nuget_project,
    parse_packages_lock,
    parse_project_assets,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class TestParsePackagesLock:
    """Tests for parsing packages.lock.json format."""

    def test_parse_packages_lock_basic(self):
        """Parse packages.lock.json with multiple frameworks.

        Verifies VAL-NUGET-001: Parse NuGet packages.lock.json.
        """
        fixture = FIXTURES_DIR / "packages.lock.json"
        components = parse_packages_lock(fixture)

        # Should extract all dependencies
        assert len(components) >= 3

        # Verify expected packages are present
        package_names = {c.name for c in components}
        assert "Newtonsoft.Json" in package_names
        assert "Serilog" in package_names
        assert "Microsoft.CSharp" in package_names

    def test_purl_format(self):
        """All components have purl with pkg:nuget/ format.

        Verifies VAL-NUGET-001: Extract purl in pkg:nuget/{packageId}@{version} format.
        """
        fixture = FIXTURES_DIR / "packages.lock.json"
        components = parse_packages_lock(fixture)

        for component in components:
            assert component.purl.startswith("pkg:nuget/"), (
                f"Component {component.name} has invalid purl: {component.purl}"
            )
            assert "@" in component.purl, f"Purl missing version: {component.purl}"

    def test_extract_dependency_types(self):
        """Extract dependency types (Direct, Transitive, Project).

        Verifies VAL-NUGET-002: Extract NuGet dependency metadata.
        """
        fixture = FIXTURES_DIR / "packages.lock.json"
        components = parse_packages_lock(fixture)

        # Find direct dependency
        newtonsoft = next(
            (c for c in components if c.name == "Newtonsoft.Json"), None
        )
        assert newtonsoft is not None
        assert newtonsoft.dependency_type == "Direct"

        # Find transitive dependency
        ms_csharp = next((c for c in components if c.name == "Microsoft.CSharp"), None)
        assert ms_csharp is not None
        assert ms_csharp.dependency_type == "Transitive"

    def test_content_hash_extraction(self):
        """Extract content hash for integrity verification.

        Verifies VAL-NUGET-002: Extract contentHash from packages.lock.json.
        """
        fixture = FIXTURES_DIR / "packages.lock.json"
        components = parse_packages_lock(fixture)

        newtonsoft = next(
            (c for c in components if c.name == "Newtonsoft.Json"), None
        )
        assert newtonsoft is not None
        assert newtonsoft.content_hash is not None
        assert len(newtonsoft.content_hash) > 20

    def test_target_framework_handling(self):
        """Handle multiple target frameworks (net6.0, netstandard2.0).

        Verifies VAL-NUGET-003: Handle NuGet target frameworks.
        """
        fixture = FIXTURES_DIR / "packages.lock.json"
        components = parse_packages_lock(fixture)

        # Newtonsoft.Json appears in both net6.0 and netstandard2.0
        newtonsoft = next(
            (c for c in components if c.name == "Newtonsoft.Json"), None
        )
        assert newtonsoft is not None
        assert newtonsoft.target_framework is not None
        assert ("net6.0" in newtonsoft.target_framework or
                "netstandard2.0" in newtonsoft.target_framework)

    def test_transitive_dependencies(self):
        """Include all transitive dependencies from packages.lock.json.

        Verifies VAL-NUGET-004: Handle NuGet transitive dependencies.
        """
        fixture = FIXTURES_DIR / "packages.lock.json"
        components = parse_packages_lock(fixture)

        # Should have both direct and transitive dependencies
        direct_count = sum(1 for c in components if c.dependency_type == "Direct")
        transitive_count = sum(1 for c in components if c.dependency_type == "Transitive")

        assert direct_count > 0, "Should have direct dependencies"
        assert transitive_count > 0, "Should have transitive dependencies"

    def test_nested_dependencies(self):
        """Extract nested dependency relationships."""
        fixture = FIXTURES_DIR / "packages.lock.json"
        components = parse_packages_lock(fixture)

        # Find package with nested dependencies
        unsafe_pkg = next(
            (c for c in components if "Unsafe" in c.name), None
        )
        if unsafe_pkg:
            assert len(unsafe_pkg.dependencies) > 0
            assert "Microsoft.NETCore.Platforms" in unsafe_pkg.dependencies

    def test_empty_lockfile(self):
        """Handle empty packages.lock.json gracefully."""
        fixture = FIXTURES_DIR / "packages-empty.lock.json"
        components = parse_packages_lock(fixture)

        assert len(components) == 0

    def test_missing_file(self):
        """Raise FileNotFoundError for missing file."""
        fixture = FIXTURES_DIR / "nonexistent.lock.json"

        with pytest.raises(FileNotFoundError):
            parse_packages_lock(fixture)

    def test_malformed_json(self):
        """Raise ParseError for malformed JSON."""
        fixture = FIXTURES_DIR / "packages-malformed.lock.json"

        with pytest.raises(ParseError):
            parse_packages_lock(fixture)

    def test_requested_version(self):
        """Extract requested version for direct dependencies."""
        fixture = FIXTURES_DIR / "packages.lock.json"
        components = parse_packages_lock(fixture)

        newtonsoft = next(
            (c for c in components
             if c.name == "Newtonsoft.Json" and c.dependency_type == "Direct"),
            None
        )
        assert newtonsoft is not None
        assert newtonsoft.requested_version is not None
        assert "13.0.1" in newtonsoft.requested_version


class TestParseProjectAssets:
    """Tests for parsing project.assets.json format."""

    def test_parse_project_assets_basic(self):
        """Parse project.assets.json file.

        Verifies expectedBehavior: Parse project.assets.json for projects without lock file.
        """
        fixture = FIXTURES_DIR / "project.assets.json"
        components = parse_project_assets(fixture)

        # Should extract dependencies
        assert len(components) >= 2

        package_names = {c.name for c in components}
        assert "AutoMapper" in package_names
        assert "Microsoft.CSharp" in package_names

    def test_project_assets_purl_format(self):
        """All components have valid purl from project.assets.json."""
        fixture = FIXTURES_DIR / "project.assets.json"
        components = parse_project_assets(fixture)

        for component in components:
            assert component.purl.startswith("pkg:nuget/"), (
                f"Component {component.name} has invalid purl: {component.purl}"
            )

    def test_project_assets_multiple_frameworks(self):
        """Handle multiple target frameworks in project.assets.json."""
        fixture = FIXTURES_DIR / "project.assets.json"
        components = parse_project_assets(fixture)

        # Components should have target framework info
        for component in components:
            assert component.target_framework is not None
            assert component.target_framework in ["net6.0", "net7.0"]

    def test_project_assets_direct_vs_transitive(self):
        """Determine direct vs transitive dependencies from project.assets.json."""
        fixture = FIXTURES_DIR / "project.assets.json"
        components = parse_project_assets(fixture)

        # AutoMapper should be direct (from projectFileDependencyGroups)
        automapper = next((c for c in components if c.name == "AutoMapper"), None)
        assert automapper is not None
        assert automapper.dependency_type == "Direct"

        # Microsoft.CSharp should be transitive
        ms_csharp = next((c for c in components if c.name == "Microsoft.CSharp"), None)
        assert ms_csharp is not None
        assert ms_csharp.dependency_type == "Transitive"

    def test_project_assets_empty(self):
        """Handle empty project.assets.json."""
        fixture = FIXTURES_DIR / "project-empty.assets.json"
        components = parse_project_assets(fixture)

        assert len(components) == 0

    def test_project_assets_missing_file(self):
        """Raise FileNotFoundError for missing project.assets.json."""
        fixture = FIXTURES_DIR / "nonexistent.assets.json"

        with pytest.raises(FileNotFoundError):
            parse_project_assets(fixture)


class TestProjectTypeHandling:
    """Tests for handling project references in lockfiles."""

    def test_project_reference_type(self):
        """Handle Project type dependencies correctly."""
        fixture = FIXTURES_DIR / "packages-with-project.lock.json"
        components = parse_packages_lock(fixture)

        # Find project reference
        project_ref = next(
            (c for c in components if c.name == "MyProject.Core"), None
        )
        assert project_ref is not None
        assert project_ref.dependency_type == "Project"
        assert project_ref.is_project_reference is True

    def test_project_dependencies_extracted(self):
        """Extract dependencies from project references."""
        fixture = FIXTURES_DIR / "packages-with-project.lock.json"
        components = parse_packages_lock(fixture)

        project_ref = next(
            (c for c in components if c.name == "MyProject.Core"), None
        )
        assert project_ref is not None
        assert "Newtonsoft.Json" in project_ref.dependencies


class TestMultiProjectAggregation:
    """Tests for aggregating dependencies from multiple projects."""

    def test_aggregate_solution_dependencies(self):
        """Aggregate dependencies from multiple projects.

        Verifies VAL-NUGET-009: Handle multiple NuGet lock files.
        """
        lockfiles = [
            FIXTURES_DIR / "packages.lock.json",
            FIXTURES_DIR / "project.assets.json",
        ]

        components, metadata = aggregate_solution_dependencies(lockfiles)

        assert metadata["project_count"] == 2
        assert len(metadata["projects"]) == 2

        # Should have components from both
        package_names = {c.name for c in components}
        assert "Newtonsoft.Json" in package_names
        assert "AutoMapper" in package_names

    def test_aggregate_deduplication(self):
        """Deduplicate packages across multiple projects."""
        lockfiles = [
            FIXTURES_DIR / "packages.lock.json",
            FIXTURES_DIR / "packages-with-project.lock.json",
        ]

        components, _ = aggregate_solution_dependencies(lockfiles)

        # Newtonsoft.Json appears in both but should only be once
        newtonsoft_count = sum(
            1 for c in components if c.name == "Newtonsoft.Json"
        )
        assert newtonsoft_count == 1

    def test_aggregate_target_frameworks(self):
        """Aggregate target frameworks from all projects."""
        lockfiles = [FIXTURES_DIR / "packages.lock.json"]

        _, metadata = aggregate_solution_dependencies(lockfiles)

        assert len(metadata["target_frameworks"]) > 0
        assert "net6.0" in metadata["target_frameworks"]


class TestFindNuGetProjects:
    """Tests for finding NuGet projects in a directory."""

    def test_find_nuget_projects(self, tmp_path: Path):
        """Find all NuGet lockfiles in a directory."""
        # Create a temp directory structure
        project1 = tmp_path / "Project1"
        project1.mkdir()
        (project1 / "packages.lock.json").write_text('{"version": 1}')

        project2 = tmp_path / "Project2"
        project2.mkdir()
        (project2 / "project.assets.json").write_text('{"version": 3}')

        lockfiles = find_nuget_projects(tmp_path)

        # Should find both
        assert len(lockfiles) == 2

    def test_find_prefers_lock_file(self, tmp_path: Path):
        """Prefer packages.lock.json over project.assets.json in same directory."""
        project = tmp_path / "Project"
        project.mkdir()
        (project / "packages.lock.json").write_text('{"version": 1}')
        (project / "project.assets.json").write_text('{"version": 3}')

        lockfiles = find_nuget_projects(tmp_path)

        # Should only find packages.lock.json, not project.assets.json
        assert len(lockfiles) == 1
        assert lockfiles[0].name == "packages.lock.json"


class TestParseNuGetProject:
    """Tests for the generic parse_nuget_project function."""

    def test_parse_packages_lock(self):
        """Parse packages.lock.json using generic function."""
        fixture = FIXTURES_DIR / "packages.lock.json"
        components = parse_nuget_project(fixture)

        assert len(components) > 0
        assert all(c.purl.startswith("pkg:nuget/") for c in components)

    def test_parse_project_assets(self):
        """Parse project.assets.json using generic function."""
        fixture = FIXTURES_DIR / "project.assets.json"
        components = parse_nuget_project(fixture)

        assert len(components) > 0
        assert all(c.purl.startswith("pkg:nuget/") for c in components)

    def test_parse_unknown_format(self):
        """Raise error for unknown file format."""
        fixture = FIXTURES_DIR / "unknown-format.txt"

        with pytest.raises(ParseError):
            parse_nuget_project(fixture)


class TestComponentModel:
    """Tests for the Component dataclass."""

    def test_component_creation(self):
        """Create a component with all required fields."""
        component = Component(
            name="Newtonsoft.Json",
            version="13.0.1",
            dependency_type="Direct",
        )

        assert component.name == "Newtonsoft.Json"
        assert component.version == "13.0.1"
        assert component.ecosystem == "nuget"
        assert component.dependency_type == "Direct"
        assert component.purl == "pkg:nuget/Newtonsoft.Json@13.0.1"

    def test_component_purl_generation(self):
        """PURL is auto-generated if not provided."""
        component = Component(
            name="Serilog",
            version="2.10.0",
        )

        assert component.purl == "pkg:nuget/Serilog@2.10.0"

    def test_component_with_optional_fields(self):
        """Create component with all optional fields."""
        component = Component(
            name="TestPackage",
            version="1.0.0",
            dependency_type="Direct",
            target_framework="net6.0",
            content_hash="abc123",
            requested_version="[1.0.0, )",
            dependencies=["Dep1", "Dep2"],
            is_project_reference=False,
        )

        assert component.target_framework == "net6.0"
        assert component.content_hash == "abc123"
        assert component.requested_version == "[1.0.0, )"
        assert component.dependencies == ["Dep1", "Dep2"]
