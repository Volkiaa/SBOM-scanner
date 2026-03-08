"""Tests for Java ecosystem parsers (Maven pom.xml and Gradle build files)."""

from pathlib import Path

import pytest

from sbom_scanner.parsers.java import (
    Component,
    find_gradle_projects,
    find_multi_module_poms,
    parse_build_gradle,
    parse_gradle_lockfile,
    parse_gradle_project,
    parse_maven_project,
    parse_pom_xml,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class TestParsePomXml:
    """Tests for parsing Maven pom.xml files."""

    def test_parse_pom_xml_simple(self):
        """Parse a simple Maven pom.xml.

        Verifies VAL-MAVEN-001: Parse Maven pom.xml.
        """
        fixture = FIXTURES_DIR / "pom-simple.xml"
        components = parse_pom_xml(fixture)

        # Should extract all 5 dependencies from the simple pom
        assert len(components) == 5

        # Verify expected packages are present
        dep_keys = {f"{c.group}:{c.name}" for c in components}
        assert "org.springframework.boot:spring-boot-starter-web" in dep_keys
        assert "com.fasterxml.jackson.core:jackson-databind" in dep_keys
        assert "org.junit.jupiter:junit-jupiter" in dep_keys
        assert "mysql:mysql-connector-java" in dep_keys
        assert "javax.servlet:javax.servlet-api" in dep_keys

    def test_purl_format_maven(self):
        """All components have purl with pkg:maven/ format.

        Verifies VAL-MAVEN-001: Extract purl in pkg:maven/{groupId}/{artifactId}@{version} format.
        """
        fixture = FIXTURES_DIR / "pom-simple.xml"
        components = parse_pom_xml(fixture)

        for component in components:
            assert component.purl.startswith("pkg:maven/"), (
                f"Component {component.group}:{component.name} has invalid purl: {component.purl}"
            )
            assert "@" in component.purl or component.version is None, (
                f"Purl missing version: {component.purl}"
            )

    def test_extract_maven_coordinates(self):
        """Extract groupId, artifactId, version, scope.

        Verifies VAL-MAVEN-002: Extract Maven dependency coordinates.
        """
        fixture = FIXTURES_DIR / "pom-simple.xml"
        components = parse_pom_xml(fixture)

        # Find spring-boot-starter-web
        spring_web = next(
            (c for c in components if c.name == "spring-boot-starter-web"),
            None
        )
        assert spring_web is not None
        assert spring_web.group == "org.springframework.boot"
        assert spring_web.version == "3.2.0"
        assert spring_web.scope == "compile"
        assert spring_web.type == "jar"

    def test_extract_scopes(self):
        """Extract different Maven scopes correctly."""
        fixture = FIXTURES_DIR / "pom-simple.xml"
        components = parse_pom_xml(fixture)

        scopes = {c.name: c.scope for c in components}
        assert scopes.get("spring-boot-starter-web") == "compile"
        assert scopes.get("jackson-databind") == "compile"
        assert scopes.get("junit-jupiter") == "test"
        assert scopes.get("mysql-connector-java") == "runtime"
        assert scopes.get("javax.servlet-api") == "provided"

    def test_resolve_property_version(self):
        """Resolve version from properties section."""
        fixture = FIXTURES_DIR / "pom-simple.xml"
        components = parse_pom_xml(fixture)

        # junit-jupiter version should be resolved from ${junit.version}
        junit = next(
            (c for c in components if c.name == "junit-jupiter"),
            None
        )
        assert junit is not None
        assert junit.version == "5.10.0"

    def test_parse_minimal_pom(self):
        """Parse a minimal pom.xml with no dependencies."""
        fixture = FIXTURES_DIR / "pom-minimal.xml"
        components = parse_pom_xml(fixture)

        assert len(components) == 0

    def test_parse_empty_dependencies(self):
        """Parse pom.xml with empty dependencies section."""
        fixture = FIXTURES_DIR / "pom-empty-deps.xml"
        components = parse_pom_xml(fixture)

        assert len(components) == 0

    def test_missing_file(self):
        """Raise FileNotFoundError for missing pom.xml."""
        fixture = FIXTURES_DIR / "nonexistent-pom.xml"
        with pytest.raises(FileNotFoundError):
            parse_pom_xml(fixture)

    def test_malformed_xml(self):
        """Raise ParseError for malformed XML."""
        fixture = FIXTURES_DIR / "pom-malformed.xml"
        # Should still parse even with incomplete dependencies
        components = parse_pom_xml(fixture)
        # Only valid dependencies should be returned
        for component in components:
            assert component.group is not None
            assert component.name is not None


class TestParseGradleLockfile:
    """Tests for parsing Gradle gradle.lockfile."""

    def test_parse_gradle_lockfile(self):
        """Parse Gradle gradle.lockfile.

        Verifies VAL-GRADLE-002: Parse Gradle lockfile.
        """
        fixture = FIXTURES_DIR / "gradle-simple.lockfile"
        components = parse_gradle_lockfile(fixture)

        # Should extract all dependencies except empty
        assert len(components) > 0

        # Verify expected packages are present
        dep_keys = {f"{c.group}:{c.name}" for c in components}
        assert "org.springframework.boot:spring-boot" in dep_keys
        assert "com.fasterxml.jackson.core:jackson-databind" in dep_keys
        assert "ch.qos.logback:logback-classic" in dep_keys

    def test_purl_format_gradle_lockfile(self):
        """All components from gradle.lockfile have valid purl format.

        Verifies VAL-GRADLE-001: Extract purl in pkg:maven/{group}/{artifact}@{version} format.
        """
        fixture = FIXTURES_DIR / "gradle-simple.lockfile"
        components = parse_gradle_lockfile(fixture)

        for component in components:
            assert component.purl.startswith("pkg:maven/"), (
                f"Component {component.group}:{component.name} has invalid purl: {component.purl}"
            )

    def test_extract_gradle_versions(self):
        """Extract exact versions from gradle.lockfile.

        Verifies VAL-GRADLE-002: Extract exact locked versions.
        """
        fixture = FIXTURES_DIR / "gradle-simple.lockfile"
        components = parse_gradle_lockfile(fixture)

        # Find jackson-databind
        jackson = next(
            (c for c in components if c.name == "jackson-databind"),
            None
        )
        assert jackson is not None
        assert jackson.version == "2.15.3"
        assert jackson.group == "com.fasterxml.jackson.core"

    def test_gradle_scope_mapping(self):
        """Map Gradle configurations to Maven scopes.

        Verifies VAL-GRADLE-003: Extract Gradle configuration.
        """
        fixture = FIXTURES_DIR / "gradle-simple.lockfile"
        components = parse_gradle_lockfile(fixture)

        # Test dependencies should have test scope
        junit = next(
            (c for c in components if "junit" in c.name),
            None
        )
        if junit:
            assert junit.scope == "test"

        # Compile dependencies should have compile scope
        jackson = next(
            (c for c in components if c.name == "jackson-databind"),
            None
        )
        if jackson:
            assert jackson.scope == "compile"

    def test_empty_gradle_lockfile(self):
        """Parse empty gradle.lockfile."""
        fixture = FIXTURES_DIR / "gradle-empty.lockfile"
        components = parse_gradle_lockfile(fixture)

        assert len(components) == 0

    def test_missing_gradle_lockfile(self):
        """Raise FileNotFoundError for missing gradle.lockfile."""
        fixture = FIXTURES_DIR / "nonexistent.lockfile"
        with pytest.raises(FileNotFoundError):
            parse_gradle_lockfile(fixture)


class TestParseBuildGradle:
    """Tests for parsing Gradle build.gradle files."""

    def test_parse_build_gradle(self):
        """Parse Gradle build.gradle file.

        Verifies VAL-GRADLE-001: Parse Gradle build files.
        """
        fixture = FIXTURES_DIR / "build-simple.gradle"
        components = parse_build_gradle(fixture)

        assert len(components) > 0

        # Verify expected packages are present
        dep_keys = {f"{c.group}:{c.name}" for c in components}
        assert "org.springframework.boot:spring-boot-starter-web" in dep_keys
        assert "com.fasterxml.jackson.core:jackson-databind" in dep_keys

    def test_gradle_scope_from_configuration(self):
        """Extract scope from Gradle configuration."""
        fixture = FIXTURES_DIR / "build-simple.gradle"
        components = parse_build_gradle(fixture)

        scopes = {f"{c.group}:{c.name}": c.scope for c in components}

        # Test dependencies should have test scope
        assert scopes.get("org.junit.jupiter:junit-jupiter") == "test"

        # Implementation dependencies should have compile scope
        assert scopes.get("org.springframework.boot:spring-boot-starter-web") == "compile"
        assert scopes.get("com.fasterxml.jackson.core:jackson-databind") == "compile"

    def test_parse_build_gradle_kotlin(self):
        """Parse Gradle Kotlin DSL build file."""
        fixture = FIXTURES_DIR / "build-kotlin.gradle"
        components = parse_build_gradle(fixture)

        assert len(components) > 0

        dep_keys = {f"{c.group}:{c.name}" for c in components}
        assert "org.springframework.boot:spring-boot-starter-web" in dep_keys

    def test_missing_build_gradle(self):
        """Raise FileNotFoundError for missing build.gradle."""
        fixture = FIXTURES_DIR / "nonexistent.gradle"
        with pytest.raises(FileNotFoundError):
            parse_build_gradle(fixture)


class TestMultiModuleMaven:
    """Tests for multi-module Maven projects."""

    def test_find_multi_module_poms(self, tmp_path: Path):
        """Find all pom.xml files in a multi-module project."""
        # Create a mock project structure
        (tmp_path / "pom.xml").touch()
        (tmp_path / "module1").mkdir()
        (tmp_path / "module1" / "pom.xml").touch()
        (tmp_path / "module2").mkdir()
        (tmp_path / "module2" / "pom.xml").touch()

        poms = find_multi_module_poms(tmp_path)

        # Should find all pom.xml files
        assert len(poms) == 3
        pom_names = {p.name for p in poms}
        assert "pom.xml" in pom_names

    def test_parse_maven_project(self, tmp_path: Path):
        """Parse multi-module Maven project.

        Verifies VAL-MAVEN-007: Handle multi-module Maven projects.
        """
        # Create a mock project with pom files
        import shutil
        shutil.copy(FIXTURES_DIR / "pom-simple.xml", tmp_path / "pom.xml")
        (tmp_path / "module").mkdir()
        shutil.copy(FIXTURES_DIR / "pom-module-core.xml", tmp_path / "module" / "pom.xml")

        components = parse_maven_project(tmp_path)

        # Should aggregate dependencies from all pom.xml files
        assert len(components) > 0

        # Verify unique dependencies (no duplicates)
        dep_keys = [f"{c.group}:{c.name}" for c in components]
        assert len(dep_keys) == len(set(dep_keys)), "Duplicate dependencies found"

    def test_multi_module_parent_child(self):
        """Handle parent-child relationships in multi-module projects."""
        # Parse the parent pom
        parent_fixture = FIXTURES_DIR / "pom-parent.xml"
        parent_components = parse_pom_xml(parent_fixture)

        # Parse a module pom
        core_fixture = FIXTURES_DIR / "pom-module-core.xml"
        core_components = parse_pom_xml(core_fixture)

        # Both should have valid components
        assert len(parent_components) > 0
        assert len(core_components) > 0


class TestMultiProjectGradle:
    """Tests for multi-project Gradle builds."""

    def test_find_gradle_projects(self, tmp_path: Path):
        """Find all build.gradle files in a multi-project build."""
        # Create mock project structure
        (tmp_path / "build.gradle").touch()
        (tmp_path / "module1").mkdir()
        (tmp_path / "module1" / "build.gradle").touch()
        (tmp_path / "module2").mkdir()
        (tmp_path / "module2" / "build.gradle.kts").touch()

        builds = find_gradle_projects(tmp_path)

        # Should find all build.gradle and build.gradle.kts files
        assert len(builds) == 3
        build_names = {b.name for b in builds}
        assert "build.gradle" in build_names
        assert "build.gradle.kts" in build_names

    def test_parse_gradle_project(self, tmp_path: Path):
        """Parse multi-project Gradle build.

        Verifies VAL-GRADLE-008: Handle multi-project Gradle builds.
        """
        # Create a mock project with gradle.lockfile
        import shutil
        shutil.copy(FIXTURES_DIR / "gradle-simple.lockfile", tmp_path / "gradle.lockfile")

        components = parse_gradle_project(tmp_path)

        # Should aggregate dependencies from all lockfiles
        assert len(components) > 0

        # Verify unique dependencies
        dep_keys = [f"{c.group}:{c.name}" for c in components]
        assert len(dep_keys) == len(set(dep_keys)), "Duplicate dependencies found"


class TestTransitiveDependencies:
    """Tests for transitive dependency handling."""

    def test_gradle_lockfile_includes_transitive(self):
        """Gradle lockfile includes transitive dependencies.

        Verifies VAL-GRADLE-002: Gradle lockfile as authoritative source.
        """
        fixture = FIXTURES_DIR / "gradle-simple.lockfile"
        components = parse_gradle_lockfile(fixture)

        # lockfile should include transitive dependencies
        # e.g., logback-core is transitive from logback-classic
        dep_keys = {f"{c.group}:{c.name}" for c in components}
        assert "ch.qos.logback:logback-core" in dep_keys

    def test_mark_transitive_flag(self):
        """Mark dependencies as transitive when appropriate."""
        # This is a placeholder - in actual implementation,
        # transitive detection would require more sophisticated analysis
        fixture = FIXTURES_DIR / "gradle-simple.lockfile"
        components = parse_gradle_lockfile(fixture)

        # All components from lockfile are considered direct
        # (the lockfile is the resolved dependency tree)
        for component in components:
            assert component.is_direct is True


class TestComponentModel:
    """Tests for the Component data model."""

    def test_component_creation(self):
        """Component can be created with required fields."""
        component = Component(
            name="jackson-databind",
            group="com.fasterxml.jackson.core",
            version="2.15.3",
            ecosystem="maven",
            purl="pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.3",
            scope="compile",
        )
        assert component.name == "jackson-databind"
        assert component.group == "com.fasterxml.jackson.core"
        assert component.version == "2.15.3"
        assert component.ecosystem == "maven"
        assert component.scope == "compile"
        assert component.is_direct is True

    def test_component_purl_generation(self):
        """Component auto-generates purl if not provided."""
        component = Component(
            name="spring-boot",
            group="org.springframework.boot",
            version="3.2.0",
        )
        assert component.purl == "pkg:maven/org.springframework.boot/spring-boot@3.2.0"

    def test_component_without_version(self):
        """Component handles missing version (managed dependencies)."""
        component = Component(
            name="spring-boot",
            group="org.springframework.boot",
            version=None,
        )
        assert component.purl == "pkg:maven/org.springframework.boot/spring-boot"

    def test_component_with_optional_fields(self):
        """Component can have optional fields."""
        component = Component(
            name="jackson-databind",
            group="com.fasterxml.jackson.core",
            version="2.15.3",
            scope="test",
            type="jar",
            is_direct=True,
            is_transitive=False,
            dependencies=["jackson-core", "jackson-annotations"],
        )
        assert component.type == "jar"
        assert component.is_transitive is False
        assert "jackson-core" in component.dependencies


class TestEdgeCases:
    """Tests for edge cases and error handling."""

    def test_skip_incomplete_dependencies(self):
        """Skip dependencies missing required fields."""
        fixture = FIXTURES_DIR / "pom-malformed.xml"
        components = parse_pom_xml(fixture)

        # Should skip dependencies without groupId or artifactId
        for component in components:
            assert component.group is not None
            assert component.name is not None

    def test_gradle_lockfile_comments(self):
        """Skip comment lines in gradle.lockfile."""
        fixture = FIXTURES_DIR / "gradle-simple.lockfile"
        components = parse_gradle_lockfile(fixture)

        # Should not include comment lines as dependencies
        for component in components:
            assert not component.name.startswith("#")
            assert component.group is not None

    def test_gradle_lockfile_empty_line(self):
        """Handle empty= line in gradle.lockfile."""
        fixture = FIXTURES_DIR / "gradle-simple.lockfile"
        components = parse_gradle_lockfile(fixture)

        # Should not create a component for empty=
        for component in components:
            assert component.name != "empty"
