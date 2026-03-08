"""Severity scoring system for vulnerability analysis.

This module provides functionality for:
- Extracting CVSS scores from OSV vulnerability data
- Calculating severity ratings (CRITICAL/HIGH/MEDIUM/LOW/NONE)
- Filtering vulnerabilities by minimum severity
- Sorting vulnerabilities by severity
"""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sbom_scanner.osv.models import OSVVulnerability


class SeverityRating(Enum):
    """Severity rating levels based on CVSS scores.

    The ordering values allow comparison:
    CRITICAL (4) > HIGH (3) > MEDIUM (2) > LOW (1) > NONE (0) > UNKNOWN (-1)
    """

    CRITICAL = 4
    HIGH = 3
    MEDIUM = 2
    LOW = 1
    NONE = 0
    UNKNOWN = -1

    @property
    def display_name(self) -> str:
        """Return the display name for this severity rating."""
        return self.name

    @property
    def emoji(self) -> str:
        """Return emoji representation for this severity rating."""
        return SEVERITY_EMOJI.get(self, "⚪")

    @classmethod
    def from_string(cls, value: str) -> "SeverityRating":
        """Parse a severity rating from a string (case-insensitive).

        Args:
            value: String representation of severity (e.g., "HIGH", "high", "High")

        Returns:
            The corresponding SeverityRating enum value.

        Raises:
            ValueError: If the string does not match any severity rating.
        """
        try:
            return cls[value.upper()]
        except KeyError as e:
            valid_values = [r.name for r in cls if r != cls.UNKNOWN]
            raise ValueError(
                f"Invalid severity rating: '{value}'. Must be one of: {', '.join(valid_values)}"
            ) from e


# Emoji mapping for visual severity indicators
SEVERITY_EMOJI = {
    SeverityRating.CRITICAL: "🔴",
    SeverityRating.HIGH: "🟠",
    SeverityRating.MEDIUM: "🟡",
    SeverityRating.LOW: "🟢",
    SeverityRating.NONE: "⚪",
    SeverityRating.UNKNOWN: "⚫",
}

# CVSS score thresholds for severity ratings
CRITICAL_THRESHOLD = 9.0
HIGH_THRESHOLD = 7.0
MEDIUM_THRESHOLD = 4.0
LOW_THRESHOLD = 0.1

# Mapping of database-specific severity strings to approximate CVSS scores
# This allows us to convert GitHub/GitLab severity labels to numeric scores
SEVERITY_TO_SCORE = {
    "CRITICAL": 9.0,
    "HIGH": 7.5,
    "MODERATE": 5.5,  # GitHub uses MODERATE instead of MEDIUM
    "MEDIUM": 5.5,
    "LOW": 2.0,
    "NONE": 0.0,
    "INFORMATIONAL": 0.0,
}


def cvss_score_to_rating(score: float) -> SeverityRating:
    """Convert a CVSS score to a severity rating.

    Args:
        score: CVSS score between 0.0 and 10.0.

    Returns:
        The corresponding SeverityRating.

    Raises:
        ValueError: If score is outside valid range (0.0-10.0).

    Examples:
        >>> cvss_score_to_rating(9.5)
        <SeverityRating.CRITICAL: 4>
        >>> cvss_score_to_rating(7.5)
        <SeverityRating.HIGH: 3>
    """
    if not 0.0 <= score <= 10.0:
        raise ValueError(f"CVSS score must be between 0.0 and 10.0, got {score}")

    if score >= CRITICAL_THRESHOLD:
        return SeverityRating.CRITICAL
    elif score >= HIGH_THRESHOLD:
        return SeverityRating.HIGH
    elif score >= MEDIUM_THRESHOLD:
        return SeverityRating.MEDIUM
    elif score >= LOW_THRESHOLD:
        return SeverityRating.LOW
    else:
        return SeverityRating.NONE


def extract_cvss_score(vuln: "OSVVulnerability") -> float | None:
    """Extract the CVSS score from vulnerability data.

    Tries multiple sources in order of preference:
    1. CVSS_V3 or CVSS_V4 scores in the severity field
    2. database_specific.severity field (converted from string labels)

    When multiple CVSS scores are present, returns the highest one.

    Args:
        vuln: The OSV vulnerability to extract score from.

    Returns:
        The CVSS score as a float, or None if no score could be determined.

    Examples:
        >>> vuln = OSVVulnerability(
        ...     id="CVE-2021-1234",
        ...     severity=[Severity(type="CVSS_V3", score="7.5")]
        ... )
        >>> extract_cvss_score(vuln)
        7.5
    """
    scores: list[float] = []

    # First, try to extract from severity field (CVSS_V3, CVSS_V4, etc.)
    for sev in vuln.severity:
        if sev.score:
            # Try to parse as direct numeric score
            try:
                score = float(sev.score)
                if 0.0 <= score <= 10.0:
                    scores.append(score)
            except ValueError:
                # Not a numeric score (might be a CVSS vector string)
                # Vector string parsing is complex; we'll fall back to other sources
                pass

    # If we found CVSS scores, return the highest
    if scores:
        return max(scores)

    # Fallback: try to get from affected[].database_specific.severity
    # Many ecosystems (GitHub, npm, etc.) store severity labels here
    for aff in vuln.affected:
        db_specific = aff.get("database_specific", {})
        severity_str = db_specific.get("severity")
        if severity_str and isinstance(severity_str, str):
            severity_upper = severity_str.upper()
            if severity_upper in SEVERITY_TO_SCORE:
                return SEVERITY_TO_SCORE[severity_upper]

    return None


def calculate_severity_rating(vuln: "OSVVulnerability") -> SeverityRating:
    """Calculate the severity rating for a vulnerability.

    Args:
        vuln: The OSV vulnerability to calculate rating for.

    Returns:
        The SeverityRating based on CVSS score or database-specific severity.
        Returns UNKNOWN if no severity data is available.

    Examples:
        >>> vuln = OSVVulnerability(
        ...     id="CVE-2021-1234",
        ...     severity=[Severity(type="CVSS_V3", score="9.8")]
        ... )
        >>> calculate_severity_rating(vuln)
        <SeverityRating.CRITICAL: 4>
    """
    score = extract_cvss_score(vuln)
    if score is not None:
        return cvss_score_to_rating(score)
    return SeverityRating.UNKNOWN


def filter_by_min_severity(
    vulnerabilities: list["OSVVulnerability"],
    min_severity: SeverityRating,
) -> list["OSVVulnerability"]:
    """Filter vulnerabilities by minimum severity threshold.

    Args:
        vulnerabilities: List of vulnerabilities to filter.
        min_severity: Minimum severity rating to include (inclusive).

    Returns:
        List of vulnerabilities with severity >= min_severity.
        Vulnerabilities with UNKNOWN severity are excluded unless min_severity is UNKNOWN.

    Examples:
        >>> vulns = [
        ...     OSVVulnerability(id="CVE-1", severity=[...]),  # CRITICAL
        ...     OSVVulnerability(id="CVE-2", severity=[...]),  # MEDIUM
        ... ]
        >>> filter_by_min_severity(vulns, SeverityRating.HIGH)
        [OSVVulnerability(id="CVE-1", ...)]  # Only CRITICAL and HIGH
    """
    if not vulnerabilities:
        return []

    result = []
    for vuln in vulnerabilities:
        rating = calculate_severity_rating(vuln)
        # Include if rating is >= min_severity (higher value = more severe)
        if rating.value >= min_severity.value:
            result.append(vuln)

    return result


def sort_vulnerabilities_by_severity(
    vulnerabilities: list["OSVVulnerability"],
) -> list["OSVVulnerability"]:
    """Sort vulnerabilities by severity (highest first).

    Sorts primarily by severity rating (CRITICAL > HIGH > MEDIUM > LOW > NONE > UNKNOWN).
    For vulnerabilities with the same severity, sorts by ID for consistent ordering.

    Args:
        vulnerabilities: List of vulnerabilities to sort.

    Returns:
        New list sorted by severity (descending).

    Examples:
        >>> vulns = [
        ...     OSVVulnerability(id="CVE-MEDIUM", severity=[...]),
        ...     OSVVulnerability(id="CVE-CRITICAL", severity=[...]),
        ... ]
        >>> sort_vulnerabilities_by_severity(vulns)
        [OSVVulnerability(id="CVE-CRITICAL", ...), OSVVulnerability(id="CVE-MEDIUM", ...)]
    """
    if not vulnerabilities:
        return []

    def sort_key(vuln: "OSVVulnerability") -> tuple[int, str]:
        rating = calculate_severity_rating(vuln)
        # Negative value for descending sort (higher severity first)
        # Use ID as secondary sort for consistency
        return (-rating.value, vuln.id)

    return sorted(vulnerabilities, key=sort_key)


def aggregate_severity_statistics(
    vulnerabilities: list["OSVVulnerability"],
) -> dict[SeverityRating, int]:
    """Aggregate vulnerability counts by severity level.

    Args:
        vulnerabilities: List of vulnerabilities to aggregate.

    Returns:
        Dictionary mapping severity ratings to count of vulnerabilities.

    Examples:
        >>> vulns = [
        ...     OSVVulnerability(id="CVE-1", severity=[...]),  # CRITICAL
        ...     OSVVulnerability(id="CVE-2", severity=[...]),  # HIGH
        ...     OSVVulnerability(id="CVE-3", severity=[...]),  # HIGH
        ... ]
        >>> aggregate_severity_statistics(vulns)
        {<SeverityRating.CRITICAL: 4>: 1, <SeverityRating.HIGH: 3>: 2, ...}
    """
    stats: dict[SeverityRating, int] = {rating: 0 for rating in SeverityRating}

    for vuln in vulnerabilities:
        rating = calculate_severity_rating(vuln)
        stats[rating] += 1

    return stats


def format_severity_summary(stats: dict[SeverityRating, int]) -> str:
    """Format severity statistics as a human-readable summary.

    Args:
        stats: Dictionary mapping severity ratings to counts.

    Returns:
        Formatted summary string with emojis and counts.

    Examples:
        >>> stats = {SeverityRating.CRITICAL: 1, SeverityRating.HIGH: 2, ...}
        >>> format_severity_summary(stats)
        "🔴 CRITICAL: 1, 🟠 HIGH: 2, 🟡 MEDIUM: 0, 🟢 LOW: 0"
    """
    parts = []
    # Order by severity (highest first)
    for rating in [
        SeverityRating.CRITICAL,
        SeverityRating.HIGH,
        SeverityRating.MEDIUM,
        SeverityRating.LOW,
        SeverityRating.NONE,
    ]:
        count = stats.get(rating, 0)
        if count > 0 or rating != SeverityRating.NONE:  # Skip NONE if zero
            parts.append(f"{rating.emoji} {rating.display_name}: {count}")

    return ", ".join(parts)
