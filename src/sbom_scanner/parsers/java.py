"""Java ecosystem parsers for Maven pom.xml and Gradle build files.

Supports:
- Maven pom.xml (single and multi-module projects)
- Gradle build.gradle and build.gradle.kts
- Gradle gradle.lockfile
- Dependency scope extraction
- Transitive dependency resolution
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path


class ParseError(Exception):
    """Exception raised when parsing a lockfile fails."""

    pass


@dataclass
class Component:
    """Represents a dependency component extracted from a Java lockfile.

    Attributes:
        name: Package artifactId
        group: Package groupId
        version: Package version
        ecosystem: Package ecosystem (always "maven" for this parser)
        purl: Package URL in pkg:maven/{groupId}/{artifactId}@{version} format
        scope: Dependency scope (compile, runtime, test, provided, etc.)
        type: Artifact type (jar, pom, etc.)
        is_direct: Whether this is a direct dependency
        is_transitive: Whether this is a transitive dependency
        dependencies: List of dependency package names (groupId:artifactId)
    """
    name: str
    group: str
    version: str | None
    ecosystem: str = "maven"
    purl: str = ""
    scope: str = "compile"
    type: str = "jar"
    is_direct: bool = True
    is_transitive: bool = False
    dependencies: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        """Generate purl if not provided."""
        if not self.purl and self.version:
            self.purl = f"pkg:maven/{self.group}/{self.name}@{self.version}"
        elif not self.purl:
            self.purl = f"pkg:maven/{self.group}/{self.name}"


def _generate_purl(group: str, artifact: str, version: str | None) -> str:
    """Generate a package URL for Maven packages.

    Args:
        group: Package groupId
        artifact: Package artifactId
        version: Package version (optional)

    Returns:
        PURL string in format pkg:maven/{groupId}/{artifactId}@{version}
    """
    if version:
        return f"pkg:maven/{group}/{artifact}@{version}"
    return f"pkg:maven/{group}/{artifact}"


def _strip_namespace(tag: str) -> str:
    """Remove namespace from XML tag.

    Args:
        tag: XML tag with possible namespace

    Returns:
        Tag without namespace prefix
    """
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _get_element_text(parent: ET.Element, tag: str, default: str | None = None) -> str | None:
    """Get text content of a child element.

    Args:
        parent: Parent XML element
        tag: Child tag name (without namespace)
        default: Default value if element not found

    Returns:
        Text content or default value
    """
    for child in parent:
        if _strip_namespace(child.tag) == tag:
            return child.text
    return default


def _get_element(parent: ET.Element, tag: str) -> ET.Element | None:
    """Get a child element by tag name.

    Args:
        parent: Parent XML element
        tag: Child tag name (without namespace)

    Returns:
        Child element or None if not found
    """
    for child in parent:
        if _strip_namespace(child.tag) == tag:
            return child
    return None


def _resolve_version(version: str | None, properties: dict[str, str]) -> str | None:
    """Resolve a version that may contain property placeholders.

    Args:
        version: Version string possibly containing ${property} placeholders
        properties: Dictionary of property names to values

    Returns:
        Resolved version string or original if no placeholders
    """
    if not version:
        return None

    # Handle ${property.name} syntax
    def replace_prop(match: re.Match[str]) -> str:
        prop_name = match.group(1)
        return properties.get(prop_name, match.group(0))

    resolved = re.sub(r'\$\{([^}]+)\}', replace_prop, version)
    return resolved if resolved != version else version


def _extract_properties(root: ET.Element) -> dict[str, str]:
    """Extract properties from pom.xml properties section.

    Args:
        root: Root element of pom.xml

    Returns:
        Dictionary of property names to values
    """
    properties: dict[str, str] = {}

    properties_elem = _get_element(root, "properties")
    if properties_elem is not None:
        for prop in properties_elem:
            prop_name = _strip_namespace(prop.tag)
            if prop.text:
                properties[prop_name] = prop.text

    # Also add project coordinates as properties for ${project.*} references
    group_id = _get_element_text(root, "groupId")
    artifact_id = _get_element_text(root, "artifactId")
    version = _get_element_text(root, "version")

    if group_id:
        properties["project.groupId"] = group_id
    if artifact_id:
        properties["project.artifactId"] = artifact_id
    if version:
        properties["project.version"] = version

    return properties


def _parse_dependency(dep_elem: ET.Element, properties: dict[str, str]) -> Component | None:
    """Parse a single dependency element from pom.xml.

    Args:
        dep_elem: Dependency XML element
        properties: Dictionary of properties for version resolution

    Returns:
        Component object or None if invalid
    """
    group_id = _get_element_text(dep_elem, "groupId")
    artifact_id = _get_element_text(dep_elem, "artifactId")
    version = _get_element_text(dep_elem, "version")
    scope = _get_element_text(dep_elem, "scope", "compile")
    dep_type = _get_element_text(dep_elem, "type", "jar")

    if not group_id or not artifact_id:
        return None

    # Resolve version if it contains property placeholders
    resolved_version = _resolve_version(version, properties)

    return Component(
        name=artifact_id,
        group=group_id,
        version=resolved_version,
        purl=_generate_purl(group_id, artifact_id, resolved_version),
        scope=scope or "compile",
        type=dep_type or "jar",
        is_direct=True,
    )


def parse_pom_xml(pom_path: Path) -> list[Component]:
    """Parse a Maven pom.xml file and extract dependency components.

    Args:
        pom_path: Path to pom.xml file

    Returns:
        List of Component objects representing dependencies

    Raises:
        FileNotFoundError: If pom.xml doesn't exist
        ParseError: If XML is malformed
    """
    if not pom_path.exists():
        raise FileNotFoundError(f"POM file not found: {pom_path}")

    try:
        tree = ET.parse(pom_path)
        root = tree.getroot()
    except ET.ParseError as e:
        raise ParseError(f"Failed to parse pom.xml: Invalid XML - {e}")

    components: list[Component] = []
    properties = _extract_properties(root)

    # Parse dependencies section
    dependencies_elem = _get_element(root, "dependencies")
    if dependencies_elem is not None:
        for dep in dependencies_elem:
            if _strip_namespace(dep.tag) == "dependency":
                component = _parse_dependency(dep, properties)
                if component:
                    components.append(component)

    return components


def parse_gradle_lockfile(lockfile_path: Path) -> list[Component]:
    """Parse a Gradle gradle.lockfile and extract dependency components.

    The lockfile format is:
    group:artifact:version=configuration1,configuration2

    Args:
        lockfile_path: Path to gradle.lockfile

    Returns:
        List of Component objects representing dependencies

    Raises:
        FileNotFoundError: If lockfile doesn't exist
        ParseError: If file is malformed
    """
    if not lockfile_path.exists():
        raise FileNotFoundError(f"Gradle lockfile not found: {lockfile_path}")

    components: list[Component] = []
    seen_deps: set[str] = set()

    with open(lockfile_path, encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()

            # Skip empty lines and comments
            if not line or line.startswith("#"):
                continue

            # Skip the empty= line
            if line == "empty=":
                continue

            # Parse line: group:artifact:version=configuration1,configuration2
            if "=" not in line:
                continue

            dep_part, config_part = line.split("=", 1)

            # Parse group:artifact:version
            parts = dep_part.split(":")
            if len(parts) != 3:
                continue

            group, artifact, version = parts

            # Skip duplicates
            dep_key = f"{group}:{artifact}:{version}"
            if dep_key in seen_deps:
                continue
            seen_deps.add(dep_key)

            # Determine scope from configurations
            configs = config_part.split(",")
            scope = _gradle_config_to_scope(configs)

            component = Component(
                name=artifact,
                group=group,
                version=version,
                purl=_generate_purl(group, artifact, version),
                scope=scope,
                is_direct=True,
            )
            components.append(component)

    return components


def _gradle_config_to_scope(configs: list[str]) -> str:
    """Convert Gradle configurations to Maven scope equivalents.

    Args:
        configs: List of Gradle configuration names

    Returns:
        Maven scope equivalent
    """
    config_str = ",".join(configs).lower()

    if "test" in config_str:
        return "test"
    elif "runtime" in config_str and "compile" not in config_str:
        return "runtime"
    elif "provided" in config_str or "compileonly" in config_str:
        return "provided"
    else:
        return "compile"


def _parse_gradle_dependency_line(line: str) -> Component | None:
    """Parse a dependency declaration from build.gradle.

    Supports formats:
    - implementation 'group:artifact:version'
    - implementation "group:artifact:version"
    - implementation(group: 'group', name: 'artifact', version: 'version')
    - api 'group:artifact:version'
    - runtimeOnly 'group:artifact:version'
    - compileOnly 'group:artifact:version'
    - testImplementation 'group:artifact:version'

    Args:
        line: A line from build.gradle

    Returns:
        Component object or None if not a valid dependency line
    """
    # Pattern for string notation: config 'group:artifact:version'
    # or config "group:artifact:version" (for Kotlin DSL)
    string_pattern = re.compile(
        r'(\w+)\s*\(\s*["\']([^"\']+:([^"\']+:)+[^"\']+)["\']\s*\)'
    )

    # Also try simple string notation: config 'group:artifact:version'
    string_pattern_simple = re.compile(
        r'(\w+)\s+["\']([^"\']+:([^"\']+:)+[^"\']+)["\']'
    )

    # Pattern for map notation: config(group: 'g', name: 'n', version: 'v')
    map_pattern = re.compile(
        r'(\w+)\s*\(\s*group\s*:\s*["\']([^"\']+)["\']\s*,\s*name\s*:\s*["\']([^"\']+)["\']\s*,\s*version\s*:\s*["\']([^"\']+)["\']'
    )

    # Try map notation first
    map_match = map_pattern.search(line)
    if map_match:
        config = map_match.group(1)
        group = map_match.group(2)
        artifact = map_match.group(3)
        version = map_match.group(4)

        scope = _gradle_config_to_scope([config])
        return Component(
            name=artifact,
            group=group,
            version=version,
            purl=_generate_purl(group, artifact, version),
            scope=scope,
            is_direct=True,
        )

    # Try function-style notation: implementation("group:artifact:version")
    string_match = string_pattern.search(line)
    if string_match:
        config = string_match.group(1)
        dep_string = string_match.group(2)

        # Parse group:artifact:version
        parts = dep_string.split(":")
        if len(parts) >= 3:
            group = parts[0]
            artifact = parts[1]
            version = ":".join(parts[2:])  # Version might contain colons

            # Determine scope from configuration
            scope = _gradle_config_to_scope([config])

            return Component(
                name=artifact,
                group=group,
                version=version,
                purl=_generate_purl(group, artifact, version),
                scope=scope,
                is_direct=True,
            )

    # Try simple string notation: implementation 'group:artifact:version'
    simple_match = string_pattern_simple.search(line)
    if simple_match:
        config = simple_match.group(1)
        dep_string = simple_match.group(2)

        # Parse group:artifact:version
        parts = dep_string.split(":")
        if len(parts) >= 3:
            group = parts[0]
            artifact = parts[1]
            version = ":".join(parts[2:])  # Version might contain colons

            # Determine scope from configuration
            scope = _gradle_config_to_scope([config])

            return Component(
                name=artifact,
                group=group,
                version=version,
                purl=_generate_purl(group, artifact, version),
                scope=scope,
                is_direct=True,
            )

    return None


def parse_build_gradle(build_file_path: Path) -> list[Component]:
    """Parse a Gradle build.gradle or build.gradle.kts file.

    Extracts dependency declarations from the dependencies block.
    Note: This parser extracts declared dependencies, not transitive ones.
    For full transitive resolution, use gradle.lockfile.

    Args:
        build_file_path: Path to build.gradle or build.gradle.kts

    Returns:
        List of Component objects representing dependencies

    Raises:
        FileNotFoundError: If file doesn't exist
        ParseError: If file is malformed
    """
    if not build_file_path.exists():
        raise FileNotFoundError(f"Build file not found: {build_file_path}")

    components: list[Component] = []
    seen_deps: set[str] = set()

    in_dependencies_block = False
    brace_depth = 0

    with open(build_file_path, encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()

            # Detect dependencies block start
            if re.match(r'dependencies\s*\{', stripped):
                in_dependencies_block = True
                brace_depth = 1
                continue

            if in_dependencies_block:
                # Track brace depth
                brace_depth += stripped.count("{")
                brace_depth -= stripped.count("}")

                # Exit dependencies block
                if brace_depth <= 0:
                    in_dependencies_block = False
                    continue

                # Skip empty lines and comments within dependencies block
                if (not stripped or stripped.startswith("//") or
                        stripped.startswith("/*") or stripped.startswith("*")):
                    continue

                # Try to parse dependency line
                component = _parse_gradle_dependency_line(stripped)
                if component:
                    dep_key = f"{component.group}:{component.name}"
                    if dep_key not in seen_deps:
                        components.append(component)
                        seen_deps.add(dep_key)

    # Also try parsing lines outside dependencies block (simpler files)
    if not components:
        with open(build_file_path, encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                component = _parse_gradle_dependency_line(stripped)
                if component:
                    dep_key = f"{component.group}:{component.name}"
                    if dep_key not in seen_deps:
                        components.append(component)
                        seen_deps.add(dep_key)

    return components


def find_multi_module_poms(project_path: Path) -> list[Path]:
    """Find all pom.xml files in a multi-module Maven project.

    Args:
        project_path: Root path of the project

    Returns:
        List of pom.xml file paths
    """
    pom_files: list[Path] = []

    # Find root pom.xml
    root_pom = project_path / "pom.xml"
    if root_pom.exists():
        pom_files.append(root_pom)

    # Find all module pom.xml files
    for pom_file in project_path.rglob("pom.xml"):
        if pom_file != root_pom:
            pom_files.append(pom_file)

    return pom_files


def find_gradle_projects(project_path: Path) -> list[Path]:
    """Find all Gradle build files in a multi-project build.

    Args:
        project_path: Root path of the project

    Returns:
        List of build.gradle and build.gradle.kts file paths
    """
    build_files: list[Path] = []

    # Find root build.gradle or build.gradle.kts
    for build_name in ["build.gradle", "build.gradle.kts"]:
        root_build = project_path / build_name
        if root_build.exists():
            build_files.append(root_build)
            break

    # Find all module build files
    for build_file in project_path.rglob("build.gradle"):
        if build_file not in build_files:
            build_files.append(build_file)

    for build_file in project_path.rglob("build.gradle.kts"):
        if build_file not in build_files:
            build_files.append(build_file)

    return build_files


def parse_maven_project(project_path: Path) -> list[Component]:
    """Parse a Maven project (single or multi-module) and extract all dependencies.

    Args:
        project_path: Path to the Maven project directory

    Returns:
        List of Component objects representing all dependencies
    """
    all_components: list[Component] = []
    seen_deps: set[str] = set()

    pom_files = find_multi_module_poms(project_path)

    for pom_file in pom_files:
        try:
            components = parse_pom_xml(pom_file)
            for component in components:
                dep_key = f"{component.group}:{component.name}"
                if dep_key not in seen_deps:
                    all_components.append(component)
                    seen_deps.add(dep_key)
        except (FileNotFoundError, ParseError):
            # Skip invalid pom files
            continue

    return all_components


def parse_gradle_project(project_path: Path) -> list[Component]:
    """Parse a Gradle project (single or multi-project) and extract all dependencies.

    Prefers gradle.lockfile if available, otherwise parses build.gradle files.

    Args:
        project_path: Path to the Gradle project directory

    Returns:
        List of Component objects representing all dependencies
    """
    all_components: list[Component] = []
    seen_deps: set[str] = set()

    # First, try to find and parse gradle.lockfile(s)
    lockfile_found = False
    for lockfile in project_path.rglob("gradle.lockfile"):
        try:
            components = parse_gradle_lockfile(lockfile)
            for component in components:
                dep_key = f"{component.group}:{component.name}:{component.version}"
                if dep_key not in seen_deps:
                    all_components.append(component)
                    seen_deps.add(dep_key)
            lockfile_found = True
        except (FileNotFoundError, ParseError):
            continue

    # If no lockfiles found, parse build.gradle files
    if not lockfile_found:
        build_files = find_gradle_projects(project_path)
        for build_file in build_files:
            try:
                components = parse_build_gradle(build_file)
                for component in components:
                    dep_key = f"{component.group}:{component.name}"
                    if dep_key not in seen_deps:
                        all_components.append(component)
                        seen_deps.add(dep_key)
            except (FileNotFoundError, ParseError):
                continue

    return all_components
