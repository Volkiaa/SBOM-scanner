"""Tests for npm lockfile parsers (package-lock.json and yarn.lock)."""

from pathlib import Path

import pytest

from sbom_scanner.parsers.npm import (
    Component,
    ParseError,
    parse_package_lock,
    parse_yarn_lock,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class TestParsePackageLockV3:
    """Tests for parsing package-lock.json v3 format."""

    def test_parse_package_lock_v3(self):
        """Parse package-lock.json v3 format with packages object.

        Verifies VAL-NPM-001: Parse package-lock.json v3 format.
        """
        fixture = FIXTURES_DIR / "package-lock-v3.json"
        components = parse_package_lock(fixture)

        # Should extract all external dependencies (not the root "")
        assert len(components) > 0

        # Verify expected packages are present
        package_names = {c.name for c in components}
        assert "express" in package_names
        assert "lodash" in package_names
        assert "accepts" in package_names

    def test_purl_format_v3(self):
        """All components have purl with pkg:npm/ format.

        Verifies VAL-NPM-003: Extract npm ecosystem identifier.
        """
        fixture = FIXTURES_DIR / "package-lock-v3.json"
        components = parse_package_lock(fixture)

        for component in components:
            assert component.purl.startswith("pkg:npm/"), (
                f"Component {component.name} has invalid purl: {component.purl}"
            )
            assert "@" in component.purl, f"Purl missing version: {component.purl}"

    def test_extract_integrity_hash_v3(self):
        """Extract SHA-512 integrity hashes when available.

        Verifies expectedBehavior: Capture SHA-512 integrity hashes when available.
        """
        fixture = FIXTURES_DIR / "package-lock-v3.json"
        components = parse_package_lock(fixture)

        # Find lodash which has an integrity hash
        lodash = next((c for c in components if c.name == "lodash"), None)
        assert lodash is not None
        assert lodash.integrity is not None
        assert "sha512-" in lodash.integrity or len(lodash.integrity) > 50

    def test_direct_vs_transitive_v3(self):
        """Distinguish direct vs transitive dependencies.

        Verifies VAL-NPM-005: Distinguish direct vs transitive dependencies.
        """
        fixture = FIXTURES_DIR / "package-lock-v3.json"
        components = parse_package_lock(fixture)

        # express and lodash are direct dependencies
        express = next((c for c in components if c.name == "express"), None)
        assert express is not None
        assert express.is_direct is True

        lodash = next((c for c in components if c.name == "lodash"), None)
        assert lodash is not None
        assert lodash.is_direct is True

        # accepts is a transitive dependency (via express)
        accepts = next((c for c in components if c.name == "accepts"), None)
        assert accepts is not None
        assert accepts.is_direct is False

    def test_dependency_graph_v3(self):
        """Extract dependency relationships from v3 format."""
        fixture = FIXTURES_DIR / "package-lock-v3.json"
        components = parse_package_lock(fixture)

        # express depends on accepts
        express = next((c for c in components if c.name == "express"), None)
        assert express is not None
        assert "accepts" in express.dependencies

        # accepts depends on mime-types and negotiator
        accepts = next((c for c in components if c.name == "accepts"), None)
        assert accepts is not None
        assert "mime-types" in accepts.dependencies
        assert "negotiator" in accepts.dependencies


class TestParsePackageLockV2:
    """Tests for parsing package-lock.json v2 format."""

    def test_parse_package_lock_v2(self):
        """Parse package-lock.json v2 format with nested dependencies.

        Verifies VAL-NPM-002: Parse package-lock.json v2 format.
        """
        fixture = FIXTURES_DIR / "package-lock-v2.json"
        components = parse_package_lock(fixture)

        assert len(components) > 0

        package_names = {c.name for c in components}
        assert "axios" in package_names
        assert "follow-redirects" in package_names
        assert "form-data" in package_names

    def test_purl_format_v2(self):
        """All components from v2 have valid purl format."""
        fixture = FIXTURES_DIR / "package-lock-v2.json"
        components = parse_package_lock(fixture)

        for component in components:
            assert component.purl.startswith("pkg:npm/"), (
                f"Component {component.name} has invalid purl: {component.purl}"
            )

    def test_deeply_nested_dependencies(self):
        """Handle deeply nested transitive dependencies in v2 format."""
        fixture = FIXTURES_DIR / "package-lock-v2.json"
        components = parse_package_lock(fixture)

        # delayed-stream is nested under form-data > combined-stream
        delayed_stream = next(
            (c for c in components if c.name == "delayed-stream"), None
        )
        assert delayed_stream is not None
        assert delayed_stream.is_direct is False

        # mime-db is nested under mime-types
        mime_db = next((c for c in components if c.name == "mime-db"), None)
        assert mime_db is not None

    def test_dependency_graph_v2(self):
        """Extract dependency relationships from v2 format."""
        fixture = FIXTURES_DIR / "package-lock-v2.json"
        components = parse_package_lock(fixture)

        # axios depends on follow-redirects, form-data, proxy-from-env
        axios = next((c for c in components if c.name == "axios"), None)
        assert axios is not None
        assert "follow-redirects" in axios.dependencies
        assert "form-data" in axios.dependencies
        assert "proxy-from-env" in axios.dependencies


class TestParseYarnLockV1:
    """Tests for parsing yarn.lock v1 format."""

    def test_parse_yarn_lock_v1(self):
        """Parse yarn.lock v1 text format.

        Verifies VAL-YARN-001: Parse yarn.lock v1 format.
        """
        fixture = FIXTURES_DIR / "yarn-v1.lock"
        components = parse_yarn_lock(fixture)

        assert len(components) > 0

        package_names = {c.name for c in components}
        assert "axios" in package_names
        assert "lodash" in package_names
        assert "express" in package_names

    def test_purl_format_yarn_v1(self):
        """All yarn v1 components have valid purl format."""
        fixture = FIXTURES_DIR / "yarn-v1.lock"
        components = parse_yarn_lock(fixture)

        for component in components:
            assert component.purl.startswith("pkg:npm/"), (
                f"Component {component.name} has invalid purl: {component.purl}"
            )

    def test_extract_integrity_yarn_v1(self):
        """Extract integrity hashes from yarn v1 format."""
        fixture = FIXTURES_DIR / "yarn-v1.lock"
        components = parse_yarn_lock(fixture)

        # lodash should have integrity
        lodash = next((c for c in components if c.name == "lodash"), None)
        assert lodash is not None
        assert lodash.integrity is not None
        assert len(lodash.integrity) > 10


class TestParseYarnLockV2:
    """Tests for parsing yarn.lock v2+ format."""

    def test_parse_yarn_lock_v2(self):
        """Parse yarn.lock v2+ YAML format.

        Verifies VAL-YARN-002: Parse yarn.lock v2+ format.
        """
        fixture = FIXTURES_DIR / "yarn-v2.lock"
        components = parse_yarn_lock(fixture)

        assert len(components) > 0

        package_names = {c.name for c in components}
        assert "axios" in package_names
        assert "lodash" in package_names
        assert "express" in package_names

    def test_purl_format_yarn_v2(self):
        """All yarn v2+ components have valid purl format."""
        fixture = FIXTURES_DIR / "yarn-v2.lock"
        components = parse_yarn_lock(fixture)

        for component in components:
            assert component.purl.startswith("pkg:npm/"), (
                f"Component {component.name} has invalid purl: {component.purl}"
            )

    def test_checksum_extraction_yarn_v2(self):
        """Extract checksum from yarn v2+ format."""
        fixture = FIXTURES_DIR / "yarn-v2.lock"
        components = parse_yarn_lock(fixture)

        # Components should have integrity from checksum
        axios = next((c for c in components if c.name == "axios"), None)
        assert axios is not None
        # Yarn v2 uses checksum field
        assert axios.integrity is not None


class TestWorkspaceHandling:
    """Tests for npm workspace/monorepo handling."""

    def test_workspace_packages(self):
        """Handle workspace/monorepo packages.

        Verifies VAL-NPM-004: Handle workspace/monorepo packages.
        """
        fixture = FIXTURES_DIR / "package-lock-workspace.json"
        components = parse_package_lock(fixture)

        # Should include external dependencies
        package_names = {c.name for c in components}
        assert "lodash" in package_names
        assert "axios" in package_names

        # Should include workspace packages
        workspace_names = {c.name for c in components if c.is_workspace}
        assert "@monorepo/package-a" in workspace_names
        assert "@monorepo/package-b" in workspace_names


class TestEdgeCases:
    """Tests for edge cases and error handling."""

    def test_empty_lockfile(self):
        """Returns empty list for lockfile with no dependencies."""
        fixture = FIXTURES_DIR / "package-lock-empty.json"
        components = parse_package_lock(fixture)
        assert len(components) == 0

    def test_empty_yarn_lock(self):
        """Returns empty list for empty yarn.lock."""
        fixture = FIXTURES_DIR / "yarn-v1-empty.lock"
        components = parse_yarn_lock(fixture)
        assert len(components) == 0

    def test_malformed_json(self):
        """Raise ParseError with clear message for invalid JSON."""
        fixture = FIXTURES_DIR / "package-lock-malformed.json"
        with pytest.raises(ParseError) as exc_info:
            parse_package_lock(fixture)
        assert "json" in str(exc_info.value).lower() or "parse" in str(exc_info.value).lower()

    def test_missing_file(self):
        """Raise FileNotFoundError for missing lockfile."""
        fixture = FIXTURES_DIR / "nonexistent-lockfile.json"
        with pytest.raises(FileNotFoundError):
            parse_package_lock(fixture)

    def test_missing_version_field(self):
        """Skip packages without version field gracefully."""
        # Create a temporary lockfile with missing version
        import json
        import os
        import tempfile

        lockfile_data = {
            "name": "test",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "test", "version": "1.0.0"},
                "node_modules/lodash": {
                    "version": "4.17.21",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                },
                "node_modules/invalid": {
                    "resolved": "https://example.com/invalid.tgz",
                    # Missing version
                },
            },
        }

        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(lockfile_data, f)
            temp_path = f.name

        try:
            components = parse_package_lock(Path(temp_path))
            # Should include lodash but not the invalid entry
            package_names = {c.name for c in components}
            assert "lodash" in package_names
            assert "invalid" not in package_names
        finally:
            os.unlink(temp_path)


class TestComponentModel:
    """Tests for the Component data model."""

    def test_component_creation(self):
        """Component can be created with required fields."""
        component = Component(
            name="lodash",
            version="4.17.21",
            ecosystem="npm",
            purl="pkg:npm/lodash@4.17.21",
        )
        assert component.name == "lodash"
        assert component.version == "4.17.21"
        assert component.ecosystem == "npm"
        assert component.purl == "pkg:npm/lodash@4.17.21"
        assert component.is_direct is False  # Default
        assert component.dependencies == []

    def test_component_with_optional_fields(self):
        """Component can have optional fields."""
        component = Component(
            name="express",
            version="4.18.2",
            ecosystem="npm",
            purl="pkg:npm/express@4.18.2",
            integrity="sha512-abc123",
            resolved="https://registry.npmjs.org/express/-/express-4.18.2.tgz",
            is_direct=True,
            dependencies=["accepts", "array-flatten"],
            is_workspace=False,
        )
        assert component.integrity == "sha512-abc123"
        assert component.resolved is not None
        assert component.is_direct is True
        assert "accepts" in component.dependencies
        assert component.is_workspace is False
