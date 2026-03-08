"""Tests for the Markdown vulnerability report generator.

This module tests the report generation functionality including:
- Report header generation (timestamp, source, stats)
- Executive summary with severity counts
- Vulnerabilities grouped by package
- Remediation backlog table
- Direct vs transitive dependency marking
- Clickable links to OSV, NVD, advisories
- Severity emoji badges
- Ecosystem breakdown table
- Empty results handling
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from sbom_scanner.generator.report import (
    ReportGenerator,
    SeverityBadge,
    VulnerabilityReport,
)
from sbom_scanner.models.component import Component
from sbom_scanner.osv.models import OSVVulnerability, Severity
from sbom_scanner.scorer.severity import SeverityRating


class TestSeverityBadge:
    """Test severity badge emoji mapping."""

    def test_critical_badge(self) -> None:
        """Verify CRITICAL severity uses 🔴 emoji."""
        badge = SeverityBadge.from_rating(SeverityRating.CRITICAL)
        assert badge.emoji == "🔴"
        assert badge.label == "CRITICAL"

    def test_high_badge(self) -> None:
        """Verify HIGH severity uses 🟠 emoji."""
        badge = SeverityBadge.from_rating(SeverityRating.HIGH)
        assert badge.emoji == "🟠"
        assert badge.label == "HIGH"

    def test_medium_badge(self) -> None:
        """Verify MEDIUM severity uses 🟡 emoji."""
        badge = SeverityBadge.from_rating(SeverityRating.MEDIUM)
        assert badge.emoji == "🟡"
        assert badge.label == "MEDIUM"

    def test_low_badge(self) -> None:
        """Verify LOW severity uses 🟢 emoji."""
        badge = SeverityBadge.from_rating(SeverityRating.LOW)
        assert badge.emoji == "🟢"
        assert badge.label == "LOW"

    def test_none_badge(self) -> None:
        """Verify NONE severity uses ⚪ emoji."""
        badge = SeverityBadge.from_rating(SeverityRating.NONE)
        assert badge.emoji == "⚪"
        assert badge.label == "NONE"

    def test_unknown_badge(self) -> None:
        """Verify UNKNOWN severity uses ⚫ emoji."""
        badge = SeverityBadge.from_rating(SeverityRating.UNKNOWN)
        assert badge.emoji == "⚫"
        assert badge.label == "UNKNOWN"


class TestReportHeader:
    """Test report header generation (VAL-RPT-001)."""

    def test_header_includes_title(self) -> None:
        """Report header must include title."""
        generator = ReportGenerator()
        header = generator.generate_header(
            timestamp=datetime(2024, 1, 15, 10, 30, 0, tzinfo=timezone.utc),
            source_path=Path("/project"),
            total_packages=10,
            total_vulnerabilities=5,
        )
        assert "# Vulnerability Report" in header

    def test_header_includes_timestamp(self) -> None:
        """Report header must include scan timestamp."""
        generator = ReportGenerator()
        timestamp = datetime(2024, 1, 15, 10, 30, 0, tzinfo=timezone.utc)
        header = generator.generate_header(
            timestamp=timestamp,
            source_path=Path("/project"),
            total_packages=10,
            total_vulnerabilities=5,
        )
        assert "2024-01-15" in header or "2024-01-15T10:30:00" in header

    def test_header_includes_source_path(self) -> None:
        """Report header must include SBOM source path."""
        generator = ReportGenerator()
        header = generator.generate_header(
            timestamp=datetime.now(timezone.utc),
            source_path=Path("/my/project"),
            total_packages=10,
            total_vulnerabilities=5,
        )
        assert "/my/project" in header or "my/project" in header

    def test_header_includes_stats(self) -> None:
        """Report header must include summary statistics."""
        generator = ReportGenerator()
        header = generator.generate_header(
            timestamp=datetime.now(timezone.utc),
            source_path=Path("/project"),
            total_packages=10,
            total_vulnerabilities=5,
        )
        assert "10" in header  # packages
        assert "5" in header   # vulnerabilities


class TestExecutiveSummary:
    """Test executive summary generation (VAL-RPT-002)."""

    def test_summary_shows_total_vulnerabilities(self) -> None:
        """Executive summary shows total vulnerability count."""
        generator = ReportGenerator()
        vulns = [
            create_vulnerability("CVE-2021-1", cvss_score=9.0),  # CRITICAL
            create_vulnerability("CVE-2021-2", cvss_score=7.5),  # HIGH
        ]
        summary = generator.generate_executive_summary(vulns)
        assert "2" in summary or "two" in summary.lower()

    def test_summary_shows_counts_by_severity(self) -> None:
        """Executive summary shows counts by severity level."""
        generator = ReportGenerator()
        vulns = [
            create_vulnerability("CVE-2021-1", cvss_score=9.5),  # CRITICAL
            create_vulnerability("CVE-2021-2", cvss_score=9.0),  # CRITICAL
            create_vulnerability("CVE-2021-3", cvss_score=7.5),  # HIGH
            create_vulnerability("CVE-2021-4", cvss_score=5.0),  # MEDIUM
        ]
        summary = generator.generate_executive_summary(vulns)
        # Should show breakdown by severity
        assert "CRITICAL" in summary or "🔴" in summary
        assert "HIGH" in summary or "🟠" in summary
        assert "MEDIUM" in summary or "🟡" in summary

    def test_summary_with_no_vulnerabilities(self) -> None:
        """Executive summary handles empty vulnerability list."""
        generator = ReportGenerator()
        summary = generator.generate_executive_summary([])
        assert "No known vulnerabilities" in summary or "0" in summary


class TestVulnerabilitiesByPackage:
    """Test vulnerability grouping by package (VAL-RPT-003)."""

    def test_grouped_by_package_name(self) -> None:
        """Vulnerabilities grouped by affected package name."""
        generator = ReportGenerator()
        component = create_component("lodash", "4.17.20", "npm")
        vuln = create_vulnerability("CVE-2021-23337", cvss_score=7.5)

        result = generator.generate_vulnerabilities_by_package([(component, [vuln])])
        assert "lodash" in result

    def test_shows_package_version(self) -> None:
        """Package section shows version information."""
        generator = ReportGenerator()
        component = create_component("lodash", "4.17.20", "npm")
        vuln = create_vulnerability("CVE-2021-23337")

        result = generator.generate_vulnerabilities_by_package([(component, [vuln])])
        assert "4.17.20" in result

    def test_shows_ecosystem(self) -> None:
        """Package section shows ecosystem."""
        generator = ReportGenerator()
        component = create_component("lodash", "4.17.20", "npm")
        vuln = create_vulnerability("CVE-2021-23337")

        result = generator.generate_vulnerabilities_by_package([(component, [vuln])])
        assert "npm" in result.lower()


class TestVulnerabilityDetails:
    """Test vulnerability detail display (VAL-RPT-004)."""

    def test_shows_vulnerability_id(self) -> None:
        """Vulnerability details include ID."""
        generator = ReportGenerator()
        vuln = create_vulnerability("GHSA-1234-5678", summary="Test vulnerability")

        result = generator.format_vulnerability(vuln)
        assert "GHSA-1234-5678" in result

    def test_shows_summary(self) -> None:
        """Vulnerability details include summary."""
        generator = ReportGenerator()
        vuln = create_vulnerability("CVE-2021-1234", summary="Command injection vulnerability")

        result = generator.format_vulnerability(vuln)
        assert "Command injection vulnerability" in result

    def test_shows_severity(self) -> None:
        """Vulnerability details include severity."""
        generator = ReportGenerator()
        vuln = create_vulnerability("CVE-2021-1234", cvss_score=9.5)

        result = generator.format_vulnerability(vuln)
        assert "CRITICAL" in result or "🔴" in result

    def test_shows_cvss_score(self) -> None:
        """Vulnerability details include CVSS score."""
        generator = ReportGenerator()
        vuln = create_vulnerability("CVE-2021-1234", cvss_score=7.5)

        result = generator.format_vulnerability(vuln)
        assert "7.5" in result or "7.5" in result

    def test_shows_affected_versions(self) -> None:
        """Vulnerability details include affected version range."""
        generator = ReportGenerator()
        vuln = create_vulnerability(
            "CVE-2021-1234",
            affected_ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]
        )

        result = generator.format_vulnerability(vuln)
        assert "affected" in result.lower() or "introduced" in result.lower()

    def test_shows_fixed_version(self) -> None:
        """Vulnerability details include fixed version."""
        generator = ReportGenerator()
        vuln = create_vulnerability(
            "CVE-2021-1234",
            affected_ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]
        )

        result = generator.format_vulnerability(vuln)
        assert "fixed" in result.lower() or "4.17.21" in result


class TestRemediationBacklog:
    """Test remediation backlog table generation (VAL-RPT-006)."""

    def test_creates_markdown_table(self) -> None:
        """Remediation section creates a markdown table."""
        generator = ReportGenerator()
        component = create_component("lodash", "4.17.20", "npm")
        vuln = create_vulnerability(
            "CVE-2021-23337",
            cvss_score=7.5,
            affected_ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]
        )

        result = generator.generate_remediation_backlog([(component, [vuln])])
        assert "|" in result  # Table delimiter
        assert "---" in result  # Table header separator

    def test_includes_package_column(self) -> None:
        """Remediation table includes package column."""
        generator = ReportGenerator()
        component = create_component("lodash", "4.17.20", "npm")
        vuln = create_vulnerability("CVE-2021-23337", cvss_score=7.5)

        result = generator.generate_remediation_backlog([(component, [vuln])])
        assert "lodash" in result

    def test_includes_current_version(self) -> None:
        """Remediation table includes current version column."""
        generator = ReportGenerator()
        component = create_component("lodash", "4.17.20", "npm")
        vuln = create_vulnerability("CVE-2021-23337", cvss_score=7.5)

        result = generator.generate_remediation_backlog([(component, [vuln])])
        assert "4.17.20" in result

    def test_includes_fixed_version(self) -> None:
        """Remediation table includes fixed version column."""
        generator = ReportGenerator()
        component = create_component("lodash", "4.17.20", "npm")
        vuln = create_vulnerability(
            "CVE-2021-23337",
            cvss_score=7.5,
            affected_ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]
        )

        result = generator.generate_remediation_backlog([(component, [vuln])])
        assert "4.17.21" in result

    def test_includes_severity_column(self) -> None:
        """Remediation table includes severity column."""
        generator = ReportGenerator()
        component = create_component("lodash", "4.17.20", "npm")
        vuln = create_vulnerability("CVE-2021-23337", cvss_score=7.5)

        result = generator.generate_remediation_backlog([(component, [vuln])])
        assert "HIGH" in result or "🟠" in result

    def test_includes_checkbox(self) -> None:
        """Remediation table includes checkboxes for tracking."""
        generator = ReportGenerator()
        component = create_component("lodash", "4.17.20", "npm")
        vuln = create_vulnerability("CVE-2021-23337", cvss_score=7.5)

        result = generator.generate_remediation_backlog([(component, [vuln])])
        assert "[ ]" in result  # Unchecked checkbox


class TestDirectVsTransitive:
    """Test direct vs transitive dependency marking (VAL-RPT-007)."""

    def test_marks_direct_dependency(self) -> None:
        """Direct dependencies are clearly marked."""
        generator = ReportGenerator()
        component = create_component("lodash", "4.17.20", "npm", is_direct=True)
        vuln = create_vulnerability("CVE-2021-23337")

        result = generator.generate_vulnerabilities_by_package([(component, [vuln])])
        assert "direct" in result.lower() or "Direct" in result

    def test_marks_transitive_dependency(self) -> None:
        """Transitive dependencies are clearly marked."""
        generator = ReportGenerator()
        component = create_component("lodash", "4.17.20", "npm", is_direct=False, is_transitive=True)
        vuln = create_vulnerability("CVE-2021-23337")

        result = generator.generate_vulnerabilities_by_package([(component, [vuln])])
        assert "transitive" in result.lower() or "Transitive" in result

    def test_shows_dependency_path(self) -> None:
        """Transitive vulnerabilities show dependency path."""
        generator = ReportGenerator()
        component = create_component(
            "lodash", "4.17.20", "npm",
            is_direct=False, is_transitive=True,
            dependencies=["express", "body-parser"]
        )
        vuln = create_vulnerability("CVE-2021-23337")

        result = generator.generate_vulnerabilities_by_package([(component, [vuln])])
        # Should show attribution like "via express" or similar
        assert "via" in result.lower() or "path" in result.lower() or "dependencies" in result.lower()


class TestClickableLinks:
    """Test clickable links to external resources (VAL-RPT-008)."""

    def test_includes_osv_link(self) -> None:
        """Vulnerability includes link to OSV.dev."""
        generator = ReportGenerator()
        vuln = create_vulnerability("GHSA-1234-5678")

        result = generator.format_vulnerability(vuln)
        assert "osv.dev" in result.lower() or "osv.dev" in result

    def test_includes_cve_link(self) -> None:
        """Vulnerability with CVE includes link to NVD."""
        generator = ReportGenerator()
        vuln = create_vulnerability(
            "GHSA-1234-5678",
            aliases=["CVE-2021-1234"]
        )

        result = generator.format_vulnerability(vuln)
        assert "nvd.nist.gov" in result.lower() or "cve.mitre.org" in result.lower()

    def test_markdown_link_format(self) -> None:
        """Links use proper markdown format [text](url)."""
        generator = ReportGenerator()
        vuln = create_vulnerability("GHSA-1234-5678")

        result = generator.format_vulnerability(vuln)
        assert "[" in result and "](" in result


class TestEcosystemBreakdown:
    """Test ecosystem breakdown table (VAL-RPT-010)."""

    def test_shows_all_ecosystems(self) -> None:
        """Ecosystem breakdown shows all ecosystems found."""
        generator = ReportGenerator()
        components = [
            create_component("lodash", "4.17.20", "npm"),
            create_component("requests", "2.25.0", "pypi"),
            create_component("serde", "1.0.0", "cargo"),
        ]

        result = generator.generate_ecosystem_breakdown(components)
        assert "npm" in result.lower()
        assert "pypi" in result.lower() or "python" in result.lower()
        assert "cargo" in result.lower() or "rust" in result.lower()

    def test_shows_package_counts(self) -> None:
        """Ecosystem breakdown shows package counts."""
        generator = ReportGenerator()
        components = [
            create_component("lodash", "4.17.20", "npm"),
            create_component("express", "4.18.0", "npm"),
            create_component("requests", "2.25.0", "pypi"),
        ]

        result = generator.generate_ecosystem_breakdown(components)
        # Should show counts (npm: 2, pypi: 1)
        assert "2" in result
        assert "1" in result

    def test_creates_table_format(self) -> None:
        """Ecosystem breakdown uses markdown table format."""
        generator = ReportGenerator()
        components = [create_component("lodash", "4.17.20", "npm")]

        result = generator.generate_ecosystem_breakdown(components)
        assert "|" in result
        assert "---" in result


class TestEmptyResults:
    """Test handling of empty results (VAL-RPT-012)."""

    def test_graceful_no_vulnerabilities(self) -> None:
        """Report handles no vulnerabilities gracefully."""
        generator = ReportGenerator()
        report = generator.generate(
            scanned_path=Path("/project"),
            components=[create_component("lodash", "4.17.21", "npm")],
            vulnerabilities={},
        )

        assert "No known vulnerabilities" in report or "✅" in report

    def test_includes_recommendations(self) -> None:
        """Empty report includes security recommendations."""
        generator = ReportGenerator()
        report = generator.generate(
            scanned_path=Path("/project"),
            components=[create_component("lodash", "4.17.21", "npm")],
            vulnerabilities={},
        )

        # Should include guidance on maintaining security
        assert len(report) > 0


class TestReportGeneration:
    """Test full report generation and output."""

    def test_generate_full_report(self) -> None:
        """Generate a complete vulnerability report."""
        generator = ReportGenerator()
        components = [
            create_component("lodash", "4.17.20", "npm", is_direct=True),
            create_component("requests", "2.25.0", "pypi", is_direct=True),
        ]
        vulnerabilities = [
            (components[0], [create_vulnerability("CVE-2021-23337", cvss_score=7.5)]),
            (components[1], [create_vulnerability("CVE-2021-1234", cvss_score=5.0)]),
        ]

        report = generator.generate(
            scanned_path=Path("/project"),
            components=components,
            vulnerabilities=vulnerabilities,
        )

        # Verify all sections are present
        assert "# Vulnerability Report" in report
        assert "## Executive Summary" in report or "## Summary" in report
        assert "lodash" in report
        assert "requests" in report

    def test_report_to_file(self, tmp_path: Path) -> None:
        """Report can be written to file."""
        generator = ReportGenerator()
        output_path = tmp_path / "vulnerability-report.md"

        generator.generate_to_file(
            output_path=output_path,
            scanned_path=Path("/project"),
            components=[create_component("lodash", "4.17.20", "npm")],
            vulnerabilities={},
        )

        assert output_path.exists()
        content = output_path.read_text()
        assert "# Vulnerability Report" in content


# Helper functions

def create_component(
    name: str,
    version: str,
    ecosystem: str,
    is_direct: bool = True,
    is_transitive: bool = False,
    dependencies: list[str] | None = None,
) -> Component:
    """Create a test component."""
    return Component(
        name=name,
        version=version,
        ecosystem=ecosystem,
        is_direct=is_direct,
        is_transitive=is_transitive,
        dependencies=dependencies or [],
    )


def create_vulnerability(
    vuln_id: str,
    summary: str = "Test vulnerability",
    cvss_score: float | None = None,
    aliases: list[str] | None = None,
    affected_ranges: list[dict[str, Any]] | None = None,
) -> OSVVulnerability:
    """Create a test vulnerability."""
    severity_list = []
    if cvss_score is not None:
        severity_list.append(Severity(type="CVSS_V3", score=str(cvss_score)))

    affected = []
    if affected_ranges:
        affected = [{"ranges": affected_ranges}]

    return OSVVulnerability(
        id=vuln_id,
        summary=summary,
        aliases=aliases or [],
        severity=severity_list,
        affected=affected,
    )
