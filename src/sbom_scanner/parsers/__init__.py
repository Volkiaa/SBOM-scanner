"""Parsers for various lockfile formats."""

from sbom_scanner.parsers.cargo import (
    Component as CargoComponent,
    parse_cargo_lock,
)
from sbom_scanner.parsers.npm import (
    Component as NpmComponent,
    ParseError,
    parse_package_lock,
    parse_yarn_lock,
)
from sbom_scanner.parsers.pip import (
    Component as PipComponent,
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
    "parse_package_lock",
    "parse_yarn_lock",
    "parse_requirements_txt",
    "parse_pipfile_lock",
    "parse_poetry_lock",
    "parse_cargo_lock",
]
