"""Severity scoring module for SBOM Scanner."""

from sbom_scanner.scorer.severity import (
    SeverityRating,
    calculate_severity_rating,
    cvss_score_to_rating,
    extract_cvss_score,
    filter_by_min_severity,
    sort_vulnerabilities_by_severity,
)

__all__ = [
    "SeverityRating",
    "calculate_severity_rating",
    "cvss_score_to_rating",
    "extract_cvss_score",
    "filter_by_min_severity",
    "sort_vulnerabilities_by_severity",
]
