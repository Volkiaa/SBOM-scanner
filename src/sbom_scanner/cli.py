"""CLI argument parsing for SBOM Scanner."""

import argparse
import json
import sys
from pathlib import Path

from sbom_scanner import __version__
from sbom_scanner.generator.cyclonedx import generate_sbom
from sbom_scanner.generator.report import ReportGenerator
from sbom_scanner.models.component import Component
from sbom_scanner.osv.cache import VulnerabilityCache
from sbom_scanner.osv.client import OSVClient, OSVVulnerability
from sbom_scanner.scorer.severity import SeverityRating, filter_by_min_severity
from sbom_scanner.version import VersionMatcher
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

    parser.add_argument(
        "--vulnerability-report",
        action="store_true",
        default=False,
        help="Query OSV.dev for vulnerabilities and generate Markdown report.",
    )

    parser.add_argument(
        "--formats",
        type=str,
        default="json",
        metavar="FORMATS",
        help="Output formats: json, md, or both (comma-separated, default: json).",
    )

    parser.add_argument(
        "path_posix",
        nargs="?",
        type=Path,
        default=None,
        help="Path to project (alternative to --path flag).",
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


def query_vulnerabilities(components: list[Component]) -> dict[Component, list[OSVVulnerability]]:
    """Query OSV API for vulnerabilities in all components.

    Args:
        components: List of components to check.

    Returns:
        Dictionary mapping component to list of vulnerabilities.
    """
    from sbom_scanner.version import VersionMatcher
    
    client = OSVClient()
    cache = VulnerabilityCache()
    
    print("Querying OSV.dev for vulnerabilities...", file=sys.stderr)
    
    # Query OSV for all components - returns dict keyed by purl
    vuln_results: dict[str, list[OSVVulnerability]] = client.query_components(components)
    
    # Create purl to component mapping
    component_map = {c.purl: c for c in components}
    
    # Match versions and build vulnerability map
    vuln_map: dict[Component, list[OSVVulnerability]] = {}
    for purl, vulns in vuln_results.items():
        if purl not in component_map:
            continue
            
        component = component_map[purl]
        # Create matcher for this component's ecosystem
        matcher = VersionMatcher(component.ecosystem)
        component_vulns = []
        for vuln in vulns:
            # Check if component version is affected
            for affected in vuln.affected:
                if affected.matches_version(component.version, matcher):
                    component_vulns.append(vuln)
                    break
        
        if component_vulns:
            vuln_map[component] = component_vulns
    
    cache.close()
    print(f"Found vulnerabilities in {len(vuln_map)} package(s).", file=sys.stderr)
    return vuln_map


def generate_report(
    vuln_map: dict[Component, list[OSVVulnerability]],
    components: list[Component],
    output_path: Path | None,
    sbom_source: str
) -> Path:
    """Generate Markdown vulnerability report.

    Args:
        vuln_map: Dictionary mapping components to vulnerabilities.
        components: All scanned components.
        output_path: Output file path (default: vulnerability-report.md).
        sbom_source: Source SBOM file path or 'stdout'.

    Returns:
        Path to generated report.
    """
    generator = ReportGenerator()
    
    # Determine output path
    if output_path is None:
        output_path = Path("vulnerability-report.md")
    
    # Convert vuln_map to list of tuples for the generator
    vuln_list = list(vuln_map.items())
    
    # Generate report
    report_content = generator.generate(
        scanned_path=Path.cwd(),
        components=components,
        vulnerabilities=vuln_list
    )
    
    # Write to file
    output_path.write_text(report_content, encoding="utf-8")
    
    return output_path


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

    # Validate the path (support both --path and positional argument)
    scan_path = parsed_args.path_posix if parsed_args.path_posix else parsed_args.path
    scan_path = validate_path(scan_path)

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

    # Parse output formats (json, md, or both)
    formats = [f.strip().lower() for f in parsed_args.formats.split(",")]
    generate_json = "json" in formats or not parsed_args.vulnerability_report
    generate_md = "md" in formats or parsed_args.vulnerability_report

    # Output the SBOM (if json format requested or no vulnerability report)
    sbom_json = json.dumps(result["bom"], indent=2, default=str)

    if generate_json:
        if parsed_args.output:
            # Write to file
            output_path = parsed_args.output
            # Handle directory paths - append default filename
            if output_path.is_dir() or str(output_path).endswith('/'):
                output_path = output_path / 'sbom-output'
            if output_path.suffix != ".json":
                output_path = output_path.with_suffix(".json")
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(sbom_json)
            print(f"SBOM written to {output_path}")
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

    # Generate vulnerability report if md format or --vulnerability-report requested
    if generate_md:
        # Query OSV for vulnerabilities
        vuln_map = query_vulnerabilities(all_components)
        
        # Filter by severity if requested
        if parsed_args.min_severity:
            min_severity = SeverityRating.from_string(parsed_args.min_severity)
            # Filter vuln_map by severity
            filtered_vuln_map = {}
            for purl, vulns in vuln_map.items():
                filtered_vulns = filter_by_min_severity(vulns, min_severity)
                if filtered_vulns:
                    filtered_vuln_map[purl] = filtered_vulns
            vuln_map = filtered_vuln_map
        
        # Determine output path for report
        report_output = None
        if parsed_args.output:
            # Use same directory as SBOM output, change extension to .md
            report_output = parsed_args.output
            # Handle directory paths - append default filename
            if report_output.is_dir() or str(report_output).endswith('/'):
                report_output = report_output / 'sbom-output'
            report_output = report_output.with_suffix(".md")
        
        # Generate report
        report_path = generate_report(
            vuln_map=vuln_map,
            components=all_components,
            output_path=report_output,
            sbom_source=parsed_args.output.name if parsed_args.output else "stdout"
        )
        print(f"Vulnerability report written to {report_path}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
