"""Entry point for running sbom_scanner as a module."""

import sys

from sbom_scanner.cli import main

if __name__ == "__main__":
    sys.exit(main())
