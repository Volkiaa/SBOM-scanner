"""OSV.dev API client for vulnerability queries."""

from sbom_scanner.osv.client import OSVClient
from sbom_scanner.osv.models import (
    AffectedRange,
    OSVPackage,
    OSVQuery,
    OSVQueryBatch,
    OSVQueryResult,
    OSVResponse,
    OSVVulnerability,
    Severity,
)

__all__ = [
    "OSVClient",
    "OSVQuery",
    "OSVQueryBatch",
    "OSVQueryResult",
    "OSVResponse",
    "OSVVulnerability",
    "OSVPackage",
    "AffectedRange",
    "Severity",
]
