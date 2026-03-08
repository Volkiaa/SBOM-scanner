"""Parsers for various lockfile formats."""

from sbom_scanner.parsers.cargo import (
    Component as CargoComponent,
    parse_cargo_lock,
)
from sbom_scanner.parsers.java import (
    Component as JavaComponent,
    ParseError,
    parse_build_gradle,
    parse_gradle_lockfile,
    parse_gradle_project,
    parse_maven_project,
    parse_pom_xml,
)
from sbom_scanner.parsers.npm import (
    Component as NpmComponent,
    ParseError as NpmParseError,
    parse_package_lock,
    parse_yarn_lock,
)
from sbom_scanner.parsers.nuget import (
    Component as NuGetComponent,
    ParseError as NuGetParseError,
    aggregate_solution_dependencies,
    find_nuget_projects,
    parse_nuget_project,
    parse_packages_lock,
    parse_project_assets,
)
from sbom_scanner.parsers.pip import (
    Component as PipComponent,
    ParseError as PipParseError,
    parse_requirements_txt,
    parse_pipfile_lock,
    parse_poetry_lock,
)

# Re-export for backward compatibility
Component = NpmComponent

__all__ = [
    "Component",
    "ParseError",
    "NpmComponent",
    "PipComponent",
    "CargoComponent",
    "JavaComponent",
    "NuGetComponent",
    "parse_package_lock",
    "parse_yarn_lock",
    "parse_requirements_txt",
    "parse_pipfile_lock",
    "parse_poetry_lock",
    "parse_cargo_lock",
    "parse_pom_xml",
    "parse_build_gradle",
    "parse_gradle_lockfile",
    "parse_maven_project",
    "parse_gradle_project",
    "parse_packages_lock",
    "parse_project_assets",
    "parse_nuget_project",
    "find_nuget_projects",
    "aggregate_solution_dependencies",
]
