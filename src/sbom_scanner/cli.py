"""CLI argument parsing for SBOM Scanner."""

import argparse
import json
import sys
from pathlib import Path

from sbom_scanner import __version__
from sbom_scanner.generator.cyclonedx import generate_sbom
from sbom_scanner.models.component import Component
from sbom_scanner.osv.cache import VulnerabilityCache
from sbom_scanner.scorer.severity import SeverityRating
from sbom_scanner.parsers import (
    parse_cargo_lock,
    parse_gradle_project,
    parse_maven_project,
    parse_nuget_project,
    parse_package_lock,
    parse_pipfile_lock,
    parse_poetry_lock,
    parse_requirements_txt,
    parse_yarn_lock,
)


def create_parser() -> argparse.ArgumentParser:
    """Create and configure the argument parser.

    Returns:
        Configured ArgumentParser instance.
    """
    parser = argparse.ArgumentParser(
        prog="sbom-scanner",
        description="Scan repositories for dependency lockfiles and generate CycloneDX SBOMs.",
        epilog="""
Examples:
  sbom-scanner                    # Scan current directory
  sbom-scanner --path /project    # Scan specific directory
  sbom-scanner --output sbom.json # Save SBOM to file
  sbom-scanner --version          # Show version
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show program's version number and exit.",
    )

    parser.add_argument(
        "-p",
        "--path",
        type=Path,
        default=Path.cwd(),
        help="Path to the project directory to scan (default: current directory).",
    )

    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Output file path for the SBOM (default: stdout).",
    )

    parser.add_argument(
        "--include-transitive",
        action="store_true",
        default=False,
        help="Include transitive dependencies in the SBOM (default: direct only).",
    )

    parser.add_argument(
        "--cache-stats",
        action="store_true",
        default=False,
        help="Show vulnerability cache statistics and exit.",
    )

    parser.add_argument(
        "--clear-cache",
        action="store_true",
        default=False,
        help="Clear the vulnerability cache and exit.",
    )

    parser.add_argument(
        "--min-severity",
        type=str,
        default=None,
        choices=["critical", "high", "medium", "low", "none"],
        metavar="LEVEL",
        help="Filter vulnerabilities by minimum severity level (critical, high, medium, low, none).",
    )

    return parser


def validate_path(path: Path) -> Path:
    """Validate that the provided path exists and is a directory.

    Args:
        path: The path to validate.

    Returns:
        The resolved absolute path if valid.

    Raises:
        SystemExit: If the path does not exist or is not a directory.
    """
    if not path.exists():
        print(f"Error: Directory not found: {path}", file=sys.stderr)
        sys.exit(2)

    if not path.is_dir():
        print(f"Error: Path is not a directory: {path}", file=sys.stderr)
        sys.exit(2)

    return path.resolve()


def find_lockfiles(path: Path) -> list[Path]:
    """Find all supported lockfiles in the given directory.

    Args:
        path: The directory to search.

    Returns:
        List of paths to found lockfiles.
    """
    lockfile_patterns = [
        "package-lock.json",  # npm
        "yarn.lock",          # yarn
        "requirements.txt",   # pip
        "Pipfile.lock",       # pipenv
        "poetry.lock",        # poetry
        "Cargo.lock",         # cargo
        "pom.xml",            # maven
        "build.gradle",       # gradle
        "build.gradle.kts",   # gradle kotlin
        "packages.lock.json", # nuget
        "project.assets.json", # nuget
    ]

    lockfiles: list[Path] = []
    for pattern in lockfile_patterns:
        lockfiles.extend(path.rglob(pattern))

    return lockfiles


def parse_lockfile(lockfile_path: Path) -> list[Component]:
    """Parse a single lockfile and return unified components.

    Args:
        lockfile_path: Path to the lockfile.

    Returns:
        List of unified Component objects.
    """
    from typing import Any

    filename = lockfile_path.name.lower()
    parsed_components: list[Any]

    try:
        if filename == "package-lock.json":
            parsed_components = parse_package_lock(lockfile_path)
        elif filename == "yarn.lock":
            parsed_components = parse_yarn_lock(lockfile_path)
        elif filename == "requirements.txt":
            parsed_components = parse_requirements_txt(lockfile_path)
        elif filename == "pipfile.lock":
            parsed_components = parse_pipfile_lock(lockfile_path)
        elif filename == "poetry.lock":
            parsed_components = parse_poetry_lock(lockfile_path)
        elif filename == "cargo.lock":
            parsed_components = parse_cargo_lock(lockfile_path)
        elif filename == "pom.xml":
            # pom.xml is parsed as part of maven project, skip individual parsing
            return []
        elif filename == "packages.lock.json":
            parsed_components = parse_nuget_project(lockfile_path)
        elif filename == "project.assets.json":
            parsed_components = parse_nuget_project(lockfile_path)
        else:
            return []

        # Convert to unified components
        return [Component.from_parser_component(c) for c in parsed_components]
    except Exception as e:
        print(f"Warning: Failed to parse {lockfile_path}: {e}", file=sys.stderr)
        return []


def handle_cache_stats() -> int:
    """Handle --cache-stats flag.

    Returns:
        Exit code (0 for success).
    """
    cache = VulnerabilityCache()
    stats = cache.get_stats()
    print(stats)
    cache.close()
    return 0


def handle_clear_cache() -> int:
    """Handle --clear-cache flag.

    Returns:
        Exit code (0 for success).
    """
    cache = VulnerabilityCache()
    stats_before = cache.get_stats()
    cache.clear()
    print(f"Cache cleared successfully.")
    print(f"Removed {stats_before.package_count} packages and {stats_before.vulnerability_count} vulnerabilities.")
    cache.close()
    return 0


def main(args: list[str] | None = None) -> int:
    """Main entry point for the CLI.

    Args:
        args: Command line arguments (defaults to sys.argv[1:]).

    Returns:
        Exit code (0 for success, non-zero for errors).
    """
    parser = create_parser()
    parsed_args = parser.parse_args(args)

    # Handle cache-related flags first
    if parsed_args.cache_stats:
        return handle_cache_stats()

    if parsed_args.clear_cache:
        return handle_clear_cache()

    # Validate the path
    scan_path = validate_path(parsed_args.path)

    # Find lockfiles
    lockfiles = find_lockfiles(scan_path)

    if not lockfiles:
        print(f"No lockfiles found in {scan_path}")
        return 0

    # Parse all lockfiles and collect components
    all_components: list[Component] = []
    parsed_count = 0

    for lockfile in lockfiles:
        components = parse_lockfile(lockfile)
        if components:
            all_components.extend(components)
            parsed_count += 1

    # Also handle Maven and Gradle projects specially
    # These are detected by pom.xml and build.gradle files
    maven_lockfiles = [p for p in lockfiles if p.name.lower() == "pom.xml"]
    gradle_lockfiles = [
        p for p in lockfiles
        if p.name.lower() in ["build.gradle", "build.gradle.kts"]
    ]

    for pom_file in maven_lockfiles:
        try:
            maven_components = parse_maven_project(pom_file.parent)
            all_components.extend([
                Component.from_parser_component(c) for c in maven_components
            ])
        except Exception as e:
            print(
                f"Warning: Failed to parse Maven project at {pom_file.parent}: {e}",
                file=sys.stderr,
            )

    for gradle_file in gradle_lockfiles:
        try:
            gradle_components = parse_gradle_project(gradle_file.parent)
            all_components.extend([
                Component.from_parser_component(c) for c in gradle_components
            ])
        except Exception as e:
            print(
                f"Warning: Failed to parse Gradle project at {gradle_file.parent}: {e}",
                file=sys.stderr,
            )

    if not all_components:
        print(f"No components found in {scan_path}")
        return 0

    # Generate SBOM
    result = generate_sbom(
        components=all_components,
        scanned_path=scan_path,
        lockfile_count=len(lockfiles),
        project_count=parsed_count,
    )

    # Filter components based on --include-transitive flag
    if not parsed_args.include_transitive:
        # Filter out transitive dependencies
        # Keep: direct dependencies, workspace packages, and project references
        filtered_components = [
            c for c in all_components
            if c.is_direct or c.is_workspace or c.dependency_type in ("Direct", "Project")
        ]
        all_components = filtered_components

        # Regenerate SBOM with filtered components
        result = generate_sbom(
            components=all_components,
            scanned_path=scan_path,
            lockfile_count=len(lockfiles),
            project_count=parsed_count,
        )

    # Output the SBOM
    sbom_json = json.dumps(result["bom"], indent=2, default=str)

    if parsed_args.output:
        # Write to file
        with open(parsed_args.output, "w", encoding="utf-8") as f:
            f.write(sbom_json)
        print(f"SBOM written to {parsed_args.output}")
    else:
        # Output to stdout
        print(sbom_json)

    # Print summary
    summary = result["summary"]
    print(
        f"\nScanned {summary['projects_scanned']} project(s), "
        f"found {summary['lockfiles_found']} lockfile(s), "
        f"generated {summary['components_generated']} component(s).",
        file=sys.stderr,
    )

    return 0


if __name__ == "__main__":
    sys.exit(main())
