"""Tests for severity scoring functionality."""

from __future__ import annotations

import pytest

from sbom_scanner.osv.models import OSVVulnerability, Severity
from sbom_scanner.scorer.severity import (
    SeverityRating,
    calculate_severity_rating,
    cvss_score_to_rating,
    extract_cvss_score,
    filter_by_min_severity,
    sort_vulnerabilities_by_severity,
)


class TestCVSSScoreExtraction:
    """Test extraction of CVSS scores from OSV data."""

    def test_extract_cvss_v3_numeric_score(self) -> None:
        """Extract numeric CVSS v3 score from severity field."""
        vuln = OSVVulnerability(
            id="CVE-2021-1234",
            severity=[Severity(type="CVSS_V3", score="7.5")],
        )
        score = extract_cvss_score(vuln)
        assert score == 7.5

    def test_extract_cvss_v3_vector_string(self) -> None:
        """Handle CVSS v3 vector string format."""
        vuln = OSVVulnerability(
            id="CVE-2021-1234",
            severity=[
                Severity(
                    type="CVSS_V3",
                    score="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                )
            ],
        )
        # Vector strings should return None for direct extraction
        score = extract_cvss_score(vuln)
        assert score is None

    def test_extract_from_database_specific(self) -> None:
        """Extract severity from database_specific when CVSS unavailable."""
        vuln = OSVVulnerability(
            id="GHSA-1234",
            severity=[],
            affected=[{"database_specific": {"severity": "HIGH"}}],
        )
        score = extract_cvss_score(vuln)
        assert score == 7.5  # HIGH maps to 7.5

    def test_extract_critical_severity(self) -> None:
        """Extract CRITICAL severity from database_specific."""
        vuln = OSVVulnerability(
            id="GHSA-1234",
            severity=[],
            affected=[{"database_specific": {"severity": "CRITICAL"}}],
        )
        score = extract_cvss_score(vuln)
        assert score == 9.0

    def test_extract_medium_severity(self) -> None:
        """Extract MEDIUM severity from database_specific."""
        vuln = OSVVulnerability(
            id="GHSA-1234",
            severity=[],
            affected=[{"database_specific": {"severity": "MEDIUM"}}],
        )
        score = extract_cvss_score(vuln)
        assert score == 5.5

    def test_extract_moderate_severity(self) -> None:
        """Extract MODERATE severity (GitHub variant) from database_specific."""
        vuln = OSVVulnerability(
            id="GHSA-1234",
            severity=[],
            affected=[{"database_specific": {"severity": "MODERATE"}}],
        )
        score = extract_cvss_score(vuln)
        assert score == 5.5  # MODERATE maps to same as MEDIUM

    def test_extract_low_severity(self) -> None:
        """Extract LOW severity from database_specific."""
        vuln = OSVVulnerability(
            id="GHSA-1234",
            severity=[],
            affected=[{"database_specific": {"severity": "LOW"}}],
        )
        score = extract_cvss_score(vuln)
        assert score == 2.0

    def test_extract_none_severity(self) -> None:
        """Extract NONE severity from database_specific."""
        vuln = OSVVulnerability(
            id="GHSA-1234",
            severity=[],
            affected=[{"database_specific": {"severity": "NONE"}}],
        )
        score = extract_cvss_score(vuln)
        assert score == 0.0

    def test_no_severity_data(self) -> None:
        """Return None when no severity data available."""
        vuln = OSVVulnerability(
            id="CVE-2021-1234",
            severity=[],
            affected=[{}],
        )
        score = extract_cvss_score(vuln)
        assert score is None

    def test_multiple_severity_entries_highest_wins(self) -> None:
        """When multiple CVSS scores present, use highest."""
        vuln = OSVVulnerability(
            id="CVE-2021-1234",
            severity=[
                Severity(type="CVSS_V3", score="5.0"),
                Severity(type="CVSS_V3", score="8.5"),
                Severity(type="CVSS_V3", score="6.0"),
            ],
        )
        score = extract_cvss_score(vuln)
        assert score == 8.5


class TestCVSSToRatingConversion:
    """Test conversion of CVSS scores to severity ratings."""

    def test_critical_rating(self) -> None:
        """CVSS 9.0-10.0 maps to CRITICAL."""
        assert cvss_score_to_rating(9.0) == SeverityRating.CRITICAL
        assert cvss_score_to_rating(9.5) == SeverityRating.CRITICAL
        assert cvss_score_to_rating(10.0) == SeverityRating.CRITICAL

    def test_high_rating(self) -> None:
        """CVSS 7.0-8.9 maps to HIGH."""
        assert cvss_score_to_rating(7.0) == SeverityRating.HIGH
        assert cvss_score_to_rating(7.5) == SeverityRating.HIGH
        assert cvss_score_to_rating(8.9) == SeverityRating.HIGH

    def test_medium_rating(self) -> None:
        """CVSS 4.0-6.9 maps to MEDIUM."""
        assert cvss_score_to_rating(4.0) == SeverityRating.MEDIUM
        assert cvss_score_to_rating(5.5) == SeverityRating.MEDIUM
        assert cvss_score_to_rating(6.9) == SeverityRating.MEDIUM

    def test_low_rating(self) -> None:
        """CVSS 0.1-3.9 maps to LOW."""
        assert cvss_score_to_rating(0.1) == SeverityRating.LOW
        assert cvss_score_to_rating(2.0) == SeverityRating.LOW
        assert cvss_score_to_rating(3.9) == SeverityRating.LOW

    def test_none_rating(self) -> None:
        """CVSS 0.0 maps to NONE."""
        assert cvss_score_to_rating(0.0) == SeverityRating.NONE

    def test_invalid_scores_raise_error(self) -> None:
        """Invalid CVSS scores raise ValueError."""
        with pytest.raises(ValueError):
            cvss_score_to_rating(-0.1)
        with pytest.raises(ValueError):
            cvss_score_to_rating(10.1)


class TestCalculateSeverityRating:
    """Test full severity rating calculation from vulnerability data."""

    def test_calculate_from_cvss_score(self) -> None:
        """Calculate rating from explicit CVSS score."""
        vuln = OSVVulnerability(
            id="CVE-2021-1234",
            severity=[Severity(type="CVSS_V3", score="9.8")],
        )
        rating = calculate_severity_rating(vuln)
        assert rating == SeverityRating.CRITICAL

    def test_calculate_from_database_specific(self) -> None:
        """Calculate rating from database_specific severity."""
        vuln = OSVVulnerability(
            id="GHSA-1234",
            severity=[],
            affected=[{"database_specific": {"severity": "HIGH"}}],
        )
        rating = calculate_severity_rating(vuln)
        assert rating == SeverityRating.HIGH

    def test_calculate_unknown_severity(self) -> None:
        """Return UNKNOWN when no severity data available."""
        vuln = OSVVulnerability(
            id="CVE-2021-1234",
            severity=[],
            affected=[{}],
        )
        rating = calculate_severity_rating(vuln)
        assert rating == SeverityRating.UNKNOWN

    def test_cvss_takes_precedence_over_database(self) -> None:
        """CVSS score takes precedence over database_specific severity."""
        vuln = OSVVulnerability(
            id="CVE-2021-1234",
            severity=[Severity(type="CVSS_V3", score="9.8")],
            affected=[{"database_specific": {"severity": "MEDIUM"}}],
        )
        rating = calculate_severity_rating(vuln)
        assert rating == SeverityRating.CRITICAL


class TestFilterByMinSeverity:
    """Test filtering vulnerabilities by minimum severity threshold."""

    def test_filter_high_excludes_medium_and_low(self) -> None:
        """--min-severity HIGH excludes MEDIUM and LOW vulnerabilities."""
        vulns = [
            OSVVulnerability(
                id="CVE-1", severity=[Severity(type="CVSS_V3", score="9.0")]
            ),  # CRITICAL
            OSVVulnerability(
                id="CVE-2", severity=[Severity(type="CVSS_V3", score="7.5")]
            ),  # HIGH
            OSVVulnerability(
                id="CVE-3", severity=[Severity(type="CVSS_V3", score="5.0")]
            ),  # MEDIUM
            OSVVulnerability(
                id="CVE-4", severity=[Severity(type="CVSS_V3", score="2.0")]
            ),  # LOW
        ]
        filtered = filter_by_min_severity(vulns, SeverityRating.HIGH)
        assert len(filtered) == 2
        severities = [calculate_severity_rating(v) for v in filtered]
        assert all(s in (SeverityRating.CRITICAL, SeverityRating.HIGH) for s in severities)

    def test_filter_critical_only(self) -> None:
        """--min-severity CRITICAL shows only CRITICAL."""
        vulns = [
            OSVVulnerability(
                id="CVE-1", severity=[Severity(type="CVSS_V3", score="9.0")]
            ),  # CRITICAL
            OSVVulnerability(
                id="CVE-2", severity=[Severity(type="CVSS_V3", score="7.5")]
            ),  # HIGH
            OSVVulnerability(
                id="CVE-3", severity=[Severity(type="CVSS_V3", score="5.0")]
            ),  # MEDIUM
        ]
        filtered = filter_by_min_severity(vulns, SeverityRating.CRITICAL)
        assert len(filtered) == 1
        assert filtered[0].id == "CVE-1"

    def test_filter_medium_includes_high_and_critical(self) -> None:
        """--min-severity MEDIUM includes MEDIUM, HIGH, CRITICAL."""
        vulns = [
            OSVVulnerability(
                id="CVE-1", severity=[Severity(type="CVSS_V3", score="9.0")]
            ),  # CRITICAL
            OSVVulnerability(
                id="CVE-2", severity=[Severity(type="CVSS_V3", score="7.5")]
            ),  # HIGH
            OSVVulnerability(
                id="CVE-3", severity=[Severity(type="CVSS_V3", score="5.0")]
            ),  # MEDIUM
            OSVVulnerability(
                id="CVE-4", severity=[Severity(type="CVSS_V3", score="2.0")]
            ),  # LOW
        ]
        filtered = filter_by_min_severity(vulns, SeverityRating.MEDIUM)
        assert len(filtered) == 3
        ids = {v.id for v in filtered}
        assert ids == {"CVE-1", "CVE-2", "CVE-3"}

    def test_filter_with_unknown_severity(self) -> None:
        """Unknown severity vulnerabilities are excluded from filtered results."""
        vulns = [
            OSVVulnerability(id="CVE-1", severity=[Severity(type="CVSS_V3", score="7.5")]),  # HIGH
            OSVVulnerability(id="CVE-2", severity=[]),  # UNKNOWN
        ]
        filtered = filter_by_min_severity(vulns, SeverityRating.HIGH)
        assert len(filtered) == 1
        assert filtered[0].id == "CVE-1"

    def test_empty_list_returns_empty(self) -> None:
        """Filtering empty list returns empty list."""
        filtered = filter_by_min_severity([], SeverityRating.HIGH)
        assert filtered == []


class TestSortVulnerabilitiesBySeverity:
    """Test sorting vulnerabilities by severity."""

    def test_sort_by_severity_descending(self) -> None:
        """Vulnerabilities sorted with CRITICAL first, then HIGH, etc."""
        vulns = [
            OSVVulnerability(
                id="CVE-3", severity=[Severity(type="CVSS_V3", score="5.0")]
            ),  # MEDIUM
            OSVVulnerability(
                id="CVE-1", severity=[Severity(type="CVSS_V3", score="9.0")]
            ),  # CRITICAL
            OSVVulnerability(
                id="CVE-4", severity=[Severity(type="CVSS_V3", score="2.0")]
            ),  # LOW
            OSVVulnerability(
                id="CVE-2", severity=[Severity(type="CVSS_V3", score="7.5")]
            ),  # HIGH
        ]
        sorted_vulns = sort_vulnerabilities_by_severity(vulns)
        ids = [v.id for v in sorted_vulns]
        assert ids == ["CVE-1", "CVE-2", "CVE-3", "CVE-4"]

    def test_same_severity_sorted_by_id(self) -> None:
        """Same severity vulnerabilities sorted by ID for consistency."""
        vulns = [
            OSVVulnerability(id="CVE-B", severity=[Severity(type="CVSS_V3", score="7.5")]),  # HIGH
            OSVVulnerability(id="CVE-A", severity=[Severity(type="CVSS_V3", score="7.5")]),  # HIGH
        ]
        sorted_vulns = sort_vulnerabilities_by_severity(vulns)
        ids = [v.id for v in sorted_vulns]
        assert ids == ["CVE-A", "CVE-B"]

    def test_unknown_severity_last(self) -> None:
        """Unknown severity vulnerabilities placed at end."""
        vulns = [
            OSVVulnerability(id="CVE-2", severity=[]),  # UNKNOWN
            OSVVulnerability(id="CVE-1", severity=[Severity(type="CVSS_V3", score="7.5")]),  # HIGH
        ]
        sorted_vulns = sort_vulnerabilities_by_severity(vulns)
        ids = [v.id for v in sorted_vulns]
        assert ids == ["CVE-1", "CVE-2"]

    def test_empty_list_returns_empty(self) -> None:
        """Sorting empty list returns empty list."""
        sorted_vulns = sort_vulnerabilities_by_severity([])
        assert sorted_vulns == []


class TestSeverityRatingEnum:
    """Test SeverityRating enum properties."""

    def test_severity_ordering(self) -> None:
        """Severity ratings have correct ordering values."""
        assert SeverityRating.CRITICAL.value > SeverityRating.HIGH.value
        assert SeverityRating.HIGH.value > SeverityRating.MEDIUM.value
        assert SeverityRating.MEDIUM.value > SeverityRating.LOW.value
        assert SeverityRating.LOW.value > SeverityRating.NONE.value
        assert SeverityRating.NONE.value > SeverityRating.UNKNOWN.value

    def test_severity_display_names(self) -> None:
        """Severity ratings have correct display names."""
        assert SeverityRating.CRITICAL.display_name == "CRITICAL"
        assert SeverityRating.HIGH.display_name == "HIGH"
        assert SeverityRating.MEDIUM.display_name == "MEDIUM"
        assert SeverityRating.LOW.display_name == "LOW"
        assert SeverityRating.NONE.display_name == "NONE"
        assert SeverityRating.UNKNOWN.display_name == "UNKNOWN"

    def test_from_string_valid_inputs(self) -> None:
        """Parse severity rating from string (case-insensitive)."""
        assert SeverityRating.from_string("critical") == SeverityRating.CRITICAL
        assert SeverityRating.from_string("HIGH") == SeverityRating.HIGH
        assert SeverityRating.from_string("Medium") == SeverityRating.MEDIUM
        assert SeverityRating.from_string("low") == SeverityRating.LOW

    def test_from_string_invalid_input(self) -> None:
        """Invalid severity string raises ValueError."""
        with pytest.raises(ValueError):
            SeverityRating.from_string("invalid")
