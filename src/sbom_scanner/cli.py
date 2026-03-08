"""CLI argument parsing for SBOM Scanner."""

import argparse
import sys
from pathlib import Path

from sbom_scanner import __version__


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


def main(args: list[str] | None = None) -> int:
    """Main entry point for the CLI.

    Args:
        args: Command line arguments (defaults to sys.argv[1:]).

    Returns:
        Exit code (0 for success, non-zero for errors).
    """
    parser = create_parser()
    parsed_args = parser.parse_args(args)

    # Validate the path
    scan_path = validate_path(parsed_args.path)

    # Find lockfiles
    lockfiles = find_lockfiles(scan_path)

    if not lockfiles:
        print(f"No lockfiles found in {scan_path}")
        return 0

    # TODO: Parse lockfiles and generate SBOM
    print(f"Found {len(lockfiles)} lockfile(s) in {scan_path}")
    for lockfile in lockfiles:
        print(f"  - {lockfile.relative_to(scan_path)}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
