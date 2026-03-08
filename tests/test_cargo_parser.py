"""Tests for Cargo.lock parser."""

from pathlib import Path

import pytest

from sbom_scanner.parsers.cargo import (
    Component,
    ParseError,
    parse_cargo_lock,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class TestParseCargoLock:
    """Tests for parsing Cargo.lock format."""

    def test_parse_cargo_lock(self):
        """Parse Cargo.lock TOML format.

        Verifies VAL-CARGO-001: Parse Cargo.lock.
        """
        fixture = FIXTURES_DIR / "Cargo.lock"
        components = parse_cargo_lock(fixture)

        assert len(components) > 0

        # Verify expected packages
        package_names = {c.name for c in components}
        assert "serde" in package_names
        assert "tokio" in package_names
        assert "bytes" in package_names

    def test_purl_format(self):
        """All components have purl with pkg:cargo/ format.

        Verifies VAL-CARGO-001: Extract purl in pkg:cargo/{name}@{version} format.
        """
        fixture = FIXTURES_DIR / "Cargo.lock"
        components = parse_cargo_lock(fixture)

        for component in components:
            assert component.purl.startswith("pkg:cargo/"), (
                f"Component {component.name} has invalid purl: {component.purl}"
            )
            assert "@" in component.purl, f"Purl missing version: {component.purl}"

    def test_extract_name_version(self):
        """Extract name and version for each package.

        Verifies VAL-CARGO-002: Extract Cargo dependency metadata.
        """
        fixture = FIXTURES_DIR / "Cargo.lock"
        components = parse_cargo_lock(fixture)

        serde = next((c for c in components if c.name == "serde"), None)
        assert serde is not None
        assert serde.version == "1.0.189"

        tokio = next((c for c in components if c.name == "tokio"), None)
        assert tokio is not None
        assert tokio.version == "1.33.0"

    def test_extract_source(self):
        """Extract source (registry/git/path) for each package.

        Verifies VAL-CARGO-002: Extract source (registry/git/path).
        """
        fixture = FIXTURES_DIR / "Cargo.lock"
        components = parse_cargo_lock(fixture)

        # Registry packages should have source
        serde = next((c for c in components if c.name == "serde"), None)
        assert serde is not None
        assert serde.source is not None
        assert "registry+" in serde.source

        # Root package (my-project) might not have source
        my_project = next((c for c in components if c.name == "my-project"), None)
        assert my_project is not None

    def test_extract_checksum(self):
        """Extract checksum when available.

        Verifies VAL-CARGO-002: Extract checksum if available.
        """
        fixture = FIXTURES_DIR / "Cargo.lock"
        components = parse_cargo_lock(fixture)

        serde = next((c for c in components if c.name == "serde"), None)
        assert serde is not None
        assert serde.checksum is not None
        assert len(serde.checksum) > 0

    def test_transitive_dependencies(self):
        """Include all transitive dependencies from lockfile.

        Verifies VAL-CARGO-003: Handle Cargo transitive dependencies.
        """
        fixture = FIXTURES_DIR / "Cargo.lock"
        components = parse_cargo_lock(fixture)

        # Should include transitive dependencies
        package_names = {c.name for c in components}
        assert "serde_derive" in package_names  # transitive via serde
        assert "proc-macro2" in package_names  # transitive via serde_derive

    def test_dependency_relationships(self):
        """Extract dependency relationships from Cargo.lock.

        Verifies dependencies list is populated.
        """
        fixture = FIXTURES_DIR / "Cargo.lock"
        components = parse_cargo_lock(fixture)

        serde = next((c for c in components if c.name == "serde"), None)
        assert serde is not None
        assert "serde_derive" in serde.dependencies

        tokio = next((c for c in components if c.name == "tokio"), None)
        assert tokio is not None
        assert "bytes" in tokio.dependencies

    def test_direct_vs_transitive(self):
        """Distinguish direct vs transitive dependencies.

        Verifies is_direct flag is set correctly.
        """
        fixture = FIXTURES_DIR / "Cargo.lock"
        components = parse_cargo_lock(fixture)

        # Direct dependencies are roots (not depended on by others)
        # my-project is the main crate, so it should be direct
        my_project = next((c for c in components if c.name == "my-project"), None)
        assert my_project is not None
        assert my_project.is_direct is True

        # serde and tokio are direct dependencies of my-project
        serde = next((c for c in components if c.name == "serde"), None)
        assert serde is not None
        assert serde.is_direct is True

        tokio = next((c for c in components if c.name == "tokio"), None)
        assert tokio is not None
        assert tokio.is_direct is True

        # serde_derive is a transitive dependency (via serde)
        serde_derive = next((c for c in components if c.name == "serde_derive"), None)
        assert serde_derive is not None
        assert serde_derive.is_direct is False


class TestCargoWorkspace:
    """Tests for Cargo workspace lockfile handling."""

    def test_workspace_lockfile(self):
        """Handle Cargo workspace lockfile with multiple crates.

        Verifies VAL-CARGO-004: Handle Cargo workspace lockfile.
        """
        fixture = FIXTURES_DIR / "Cargo-workspace.lock"
        components = parse_cargo_lock(fixture)

        assert len(components) > 0

        # Should include workspace members
        package_names = {c.name for c in components}
        assert "workspace-root" in package_names
        assert "member-a" in package_names
        assert "member-b" in package_names

        # Should also include external dependencies
        assert "serde" in package_names
        assert "serde_json" in package_names

    def test_workspace_dependencies(self):
        """Extract dependencies for workspace members."""
        fixture = FIXTURES_DIR / "Cargo-workspace.lock"
        components = parse_cargo_lock(fixture)

        member_a = next((c for c in components if c.name == "member-a"), None)
        assert member_a is not None
        assert "serde" in member_a.dependencies

        member_b = next((c for c in components if c.name == "member-b"), None)
        assert member_b is not None
        assert "serde_json" in member_b.dependencies

        workspace_root = next((c for c in components if c.name == "workspace-root"), None)
        assert workspace_root is not None
        assert "member-a" in workspace_root.dependencies
        assert "member-b" in workspace_root.dependencies


class TestCargoGitSources:
    """Tests for Cargo lockfile with git sources."""

    def test_git_source_extraction(self):
        """Extract packages with git sources."""
        fixture = FIXTURES_DIR / "Cargo-git-sources.lock"
        components = parse_cargo_lock(fixture)

        # Git package should have source with git+ prefix
        git_pkg = next((c for c in components if c.name == "private-repo"), None)
        assert git_pkg is not None
        assert git_pkg.source is not None
        assert "git+" in git_pkg.source
        assert "github.com" in git_pkg.source

    def test_registry_source_extraction(self):
        """Extract packages with registry sources."""
        fixture = FIXTURES_DIR / "Cargo-git-sources.lock"
        components = parse_cargo_lock(fixture)

        serde = next((c for c in components if c.name == "serde"), None)
        assert serde is not None
        assert serde.source is not None
        assert "registry+" in serde.source


class TestCargoEdgeCases:
    """Tests for edge cases and error handling."""

    def test_empty_lockfile(self):
        """Returns empty list for lockfile with no dependencies."""
        fixture = FIXTURES_DIR / "Cargo-empty.lock"
        components = parse_cargo_lock(fixture)
        assert len(components) == 0

    def test_missing_file(self):
        """Raise FileNotFoundError for missing lockfile."""
        fixture = FIXTURES_DIR / "nonexistent-Cargo.lock"
        with pytest.raises(FileNotFoundError):
            parse_cargo_lock(fixture)

    def test_malformed_toml(self):
        """Raise ParseError for malformed TOML."""
        fixture = FIXTURES_DIR / "Cargo-malformed.lock"
        with pytest.raises(ParseError):
            parse_cargo_lock(fixture)


class TestCargoComponentModel:
    """Tests for the Component data model."""

    def test_component_creation(self):
        """Component can be created with required fields."""
        component = Component(
            name="serde",
            version="1.0.189",
            ecosystem="cargo",
            purl="pkg:cargo/serde@1.0.189",
        )
        assert component.name == "serde"
        assert component.version == "1.0.189"
        assert component.ecosystem == "cargo"
        assert component.purl == "pkg:cargo/serde@1.0.189"
        assert component.is_direct is False
        assert component.dependencies == []

    def test_component_purl_generation(self):
        """Purl is auto-generated if not provided."""
        component = Component(
            name="tokio",
            version="1.33.0",
        )
        assert component.purl == "pkg:cargo/tokio@1.33.0"

    def test_component_with_optional_fields(self):
        """Component can have optional fields."""
        component = Component(
            name="serde",
            version="1.0.189",
            source="registry+https://github.com/rust-lang/crates.io-index",
            checksum="8e422a44e74ad4001bdc8eede9a4570ab52f71190e9c076d14369f38d920f2cf",
            dependencies=["serde_derive"],
            is_direct=True,
        )
        assert component.source is not None
        assert component.checksum is not None
        assert "serde_derive" in component.dependencies
        assert component.is_direct is True
