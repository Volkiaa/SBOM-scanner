"""Markdown vulnerability report generator.

This module generates comprehensive Markdown reports for vulnerability scans,
including executive summaries, vulnerabilities grouped by package, remediation
backlogs, and ecosystem breakdowns.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sbom_scanner.models.component import Component
    from sbom_scanner.osv.models import OSVVulnerability
    from sbom_scanner.scorer.severity import SeverityRating

# Import attribution for transitive dependency path tracing
from sbom_scanner.generator.attribution import AttributionTracer


@dataclass
class SeverityBadge:
    """Represents a severity badge with emoji and label."""

    emoji: str
    label: str

    @classmethod
    def from_rating(cls, rating: "SeverityRating") -> "SeverityBadge":
        """Create a badge from a severity rating.

        Args:
            rating: The severity rating.

        Returns:
            SeverityBadge with appropriate emoji and label.
        """
        from sbom_scanner.scorer.severity import SEVERITY_EMOJI

        return cls(
            emoji=SEVERITY_EMOJI.get(rating, "⚫"),
            label=rating.display_name,
        )

    def __str__(self) -> str:
        """Return the badge as a formatted string."""
        return f"{self.emoji} {self.label}"


@dataclass
class VulnerabilityReport:
    """Represents a complete vulnerability report."""

    title: str
    timestamp: datetime
    source_path: Path
    total_packages: int
    total_vulnerabilities: int
    content: str


class ReportGenerator:
    """Generator for Markdown vulnerability reports.

    This class generates comprehensive Markdown reports containing:
    - Header with timestamp and scan statistics
    - Executive summary with vulnerability counts by severity
    - Vulnerabilities grouped by affected package
    - Detailed vulnerability information (ID, summary, severity, CVSS)
    - Remediation backlog table with checkboxes
    - Direct vs transitive dependency attribution
    - Clickable links to OSV, NVD, and other advisories
    - Ecosystem breakdown table
    """

    def __init__(self) -> None:
        """Initialize the report generator."""
        self.report_lines: list[str] = []

    def generate(
        self,
        scanned_path: Path,
        components: list["Component"],
        vulnerabilities: list[tuple["Component", list["OSVVulnerability"]]],
    ) -> str:
        """Generate a complete vulnerability report.

        Args:
            scanned_path: Path that was scanned.
            components: List of scanned components.
            vulnerabilities: Mapping of components to their vulnerabilities.

        Returns:
            Complete Markdown report as a string.
        """
        self.report_lines = []
        timestamp = datetime.now(timezone.utc)
        total_vulns = sum(len(vulns) for _, vulns in vulnerabilities)

        # Generate header
        header = self.generate_header(
            timestamp=timestamp,
            source_path=scanned_path,
            total_packages=len(components),
            total_vulnerabilities=total_vulns,
        )
        self.report_lines.append(header)
        self.report_lines.append("")

        # Generate executive summary
        all_vulns = [v for _, vulns in vulnerabilities for v in vulns]
        summary = self.generate_executive_summary(all_vulns)
        self.report_lines.append(summary)
        self.report_lines.append("")

        # Generate ecosystem breakdown
        ecosystem_section = self.generate_ecosystem_breakdown(components)
        if ecosystem_section:
            self.report_lines.append(ecosystem_section)
            self.report_lines.append("")

        # Generate vulnerabilities by package
        if vulnerabilities and total_vulns > 0:
            vulns_section = self.generate_vulnerabilities_by_package(vulnerabilities, components)
            self.report_lines.append(vulns_section)
            self.report_lines.append("")

            # Generate remediation backlog
            remediation = self.generate_remediation_backlog(vulnerabilities)
            self.report_lines.append(remediation)
            self.report_lines.append("")
        else:
            self.report_lines.append(self._generate_no_vulnerabilities_section())
            self.report_lines.append("")

        return "\n".join(self.report_lines)

    def generate_to_file(
        self,
        output_path: Path,
        scanned_path: Path,
        components: list["Component"],
        vulnerabilities: list[tuple["Component", list["OSVVulnerability"]]],
    ) -> None:
        """Generate report and write to file.

        Args:
            output_path: Path to write the report to.
            scanned_path: Path that was scanned.
            components: List of scanned components.
            vulnerabilities: Mapping of components to their vulnerabilities.
        """
        report = self.generate(scanned_path, components, vulnerabilities)
        output_path.write_text(report, encoding="utf-8")

    def generate_header(
        self,
        timestamp: datetime,
        source_path: Path,
        total_packages: int,
        total_vulnerabilities: int,
    ) -> str:
        """Generate the report header section.

        Args:
            timestamp: Scan timestamp.
            source_path: Path that was scanned.
            total_packages: Total number of packages scanned.
            total_vulnerabilities: Total number of vulnerabilities found.

        Returns:
            Header section as Markdown string.
        """
        lines = [
            "# Vulnerability Report",
            "",
            "| Property | Value |",
            "|----------|-------|",
            f"| **Scan Time** | {timestamp.isoformat()} |",
            f"| **Source** | `{source_path}` |",
            f"| **Packages Scanned** | {total_packages} |",
            f"| **Vulnerabilities Found** | {total_vulnerabilities} |",
        ]
        return "\n".join(lines)

    def generate_executive_summary(self, vulnerabilities: list["OSVVulnerability"]) -> str:
        """Generate the executive summary section.

        Args:
            vulnerabilities: List of all vulnerabilities found.

        Returns:
            Executive summary as Markdown string.
        """
        from sbom_scanner.scorer.severity import (
            SeverityRating,
            aggregate_severity_statistics,
        )

        lines = ["## Executive Summary", ""]

        if not vulnerabilities:
            lines.append("✅ **No known vulnerabilities found.**")
            lines.append("")
            lines.append(
                "Your project appears to be free of known vulnerabilities at this time."
            )
            lines.append(
                "Continue to monitor for new vulnerabilities and keep dependencies up to date."
            )
            return "\n".join(lines)

        # Count by severity
        stats = aggregate_severity_statistics(vulnerabilities)
        total = len(vulnerabilities)

        # Critical findings
        critical_count = stats.get(SeverityRating.CRITICAL, 0)
        high_count = stats.get(SeverityRating.HIGH, 0)

        lines.append(f"**Total Vulnerabilities:** {total}")
        lines.append("")

        if critical_count > 0:
            lines.append(
                f"⚠️ **Critical Findings:** {critical_count} CRITICAL severity "
                "vulnerabilities require immediate attention."
            )
            lines.append("")

        # Severity breakdown
        lines.append("### Severity Breakdown")
        lines.append("")

        for rating in [
            SeverityRating.CRITICAL,
            SeverityRating.HIGH,
            SeverityRating.MEDIUM,
            SeverityRating.LOW,
            SeverityRating.NONE,
        ]:
            count = stats.get(rating, 0)
            if count > 0:
                badge = SeverityBadge.from_rating(rating)
                lines.append(f"- {badge.emoji} **{rating.display_name}:** {count}")

        lines.append("")
        lines.append("### Recommended Actions")
        lines.append("")

        if critical_count > 0:
            lines.append(
                "1. **Immediate Action Required:** Address CRITICAL vulnerabilities "
                "before deployment."
            )
        if high_count > 0:
            lines.append(
                f"2. **High Priority:** Review and remediate {high_count} HIGH "
                "severity vulnerabilities."
            )
        lines.append(
            "3. **Regular Maintenance:** Schedule updates for MEDIUM and LOW severity issues."
        )
        lines.append(
            "4. **Continuous Monitoring:** Re-run scans after dependency updates."
        )

        return "\n".join(lines)

    def generate_ecosystem_breakdown(self, components: list["Component"]) -> str:
        """Generate the ecosystem breakdown table.

        Args:
            components: List of scanned components.

        Returns:
            Ecosystem breakdown as Markdown string.
        """
        # Group by ecosystem
        ecosystem_counts: dict[str, int] = {}
        for component in components:
            eco = component.ecosystem or "unknown"
            ecosystem_counts[eco] = ecosystem_counts.get(eco, 0) + 1

        if not ecosystem_counts:
            return ""

        lines = [
            "## Ecosystem Breakdown",
            "",
            "| Ecosystem | Packages |",
            "|-----------|----------|",
        ]

        # Sort ecosystems alphabetically
        for eco in sorted(ecosystem_counts.keys()):
            count = ecosystem_counts[eco]
            lines.append(f"| {eco.capitalize()} | {count} |")

        return "\n".join(lines)

    def generate_vulnerabilities_by_package(
        self,
        vulnerabilities: list[tuple["Component", list["OSVVulnerability"]]],
        components: list["Component"] | None = None,
    ) -> str:
        """Generate vulnerabilities grouped by package.

        Args:
            vulnerabilities: Mapping of components to their vulnerabilities.
            components: Optional full list of components for attribution tracing.

        Returns:
            Vulnerabilities section as Markdown string.
        """
        lines = ["## Vulnerabilities by Package", ""]

        # Build attribution tracer if components provided
        tracer: AttributionTracer | None = None
        if components:
            tracer = AttributionTracer(components)

        # Sort components by name for consistent ordering
        sorted_items = sorted(
            vulnerabilities,
            key=lambda item: item[0].name.lower(),
        )

        for component, vulns in sorted_items:
            if not vulns:
                continue

            # Package header
            eco_display = component.ecosystem.capitalize() if component.ecosystem else "Unknown"
            dep_type = "Direct" if component.is_direct else "Transitive"

            lines.append(f"### {component.name}@{component.version}")
            lines.append("")
            lines.append(f"**Ecosystem:** {eco_display}")
            lines.append(f"**Dependency Type:** {dep_type}")

            # Show dependency path for transitive deps using attribution tracer
            if tracer and not component.is_direct:
                path = tracer.get_path_for_component(component.name)
                if path and path.is_transitive:
                    via_str = path.format_via()
                    lines.append(f"**Via:** {via_str}")
            elif component.is_transitive and component.dependencies:
                # Fallback to simple dependency list
                path = " > ".join(component.dependencies[:3])  # Limit depth
                lines.append(f"**Via:** {path}")

            lines.append("")

            # List vulnerabilities
            for vuln in vulns:
                vuln_detail = self.format_vulnerability(vuln)
                lines.append(vuln_detail)
                lines.append("")

        return "\n".join(lines)

    def format_vulnerability(self, vuln: "OSVVulnerability") -> str:
        """Format a single vulnerability entry.

        Args:
            vuln: The vulnerability to format.

        Returns:
            Formatted vulnerability details as Markdown string.
        """
        from sbom_scanner.scorer.severity import calculate_severity_rating

        lines = []

        # Get severity info
        rating = calculate_severity_rating(vuln)
        badge = SeverityBadge.from_rating(rating)
        cvss_score = vuln.get_cvss_score()

        # Title line with ID and severity badge
        lines.append(f"#### {vuln.id} {badge}")
        lines.append("")

        # Summary
        if vuln.summary:
            lines.append(f"**Summary:** {vuln.summary}")
            lines.append("")

        # Severity details
        severity_parts = [f"**Severity:** {badge}"]
        if cvss_score is not None:
            severity_parts.append(f"CVSS Score: {cvss_score:.1f}")
        lines.append(" | ".join(severity_parts))
        lines.append("")

        # Affected versions
        affected_info = self._format_affected_versions(vuln)
        if affected_info:
            lines.append(f"**Affected:** {affected_info}")

        # Fixed version
        fixed_versions = vuln.get_fixed_versions()
        if fixed_versions:
            lines.append(f"**Fixed in:** {', '.join(fixed_versions)}")

        # Links
        links = self._generate_links(vuln)
        if links:
            lines.append("")
            lines.append(f"**References:** {' | '.join(links)}")

        return "\n".join(lines)

    def _format_affected_versions(self, vuln: "OSVVulnerability") -> str:
        """Format affected version ranges.

        Args:
            vuln: The vulnerability.

        Returns:
            Formatted affected version string.
        """
        ranges = vuln.get_affected_ranges()
        if not ranges:
            return ""

        parts = []
        for rng in ranges:
            introduced = rng.get_introduced()
            fixed = rng.get_fixed()

            if introduced == "0" and fixed:
                parts.append(f"< {fixed}")
            elif introduced and fixed:
                parts.append(f">= {introduced}, < {fixed}")
            elif introduced:
                parts.append(f">= {introduced}")
            elif fixed:
                parts.append(f"< {fixed}")

        return "; ".join(parts) if parts else ""

    def _generate_links(self, vuln: "OSVVulnerability") -> list[str]:
        """Generate clickable links to external resources.

        Args:
            vuln: The vulnerability.

        Returns:
            List of markdown link strings.
        """
        links = []

        # OSV link
        osv_url = f"https://osv.dev/vulnerability/{vuln.id}"
        links.append(f"[OSV]({osv_url})")

        # CVE link
        cve_ids = vuln.extract_cve_ids()
        for cve_id in cve_ids[:1]:  # Link to first CVE
            nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            links.append(f"[NVD]({nvd_url})")

        # GHSA link
        ghsa_ids = vuln.extract_ghsa_ids()
        for ghsa_id in ghsa_ids[:1]:
            github_url = f"https://github.com/advisories/{ghsa_id}"
            links.append(f"[GitHub]({github_url})")

        # Additional references from OSV data
        for ref in vuln.references[:2]:  # Limit to first 2 references
            url = ref.get("url", "")
            if url and "github.com" not in url and "osv.dev" not in url:
                domain = self._extract_domain(url)
                links.append(f"[{domain}]({url})")

        return links

    def _extract_domain(self, url: str) -> str:
        """Extract domain name from URL for link text.

        Args:
            url: The URL.

        Returns:
            Domain name or 'Reference'.
        """
        try:
            from urllib.parse import urlparse

            parsed = urlparse(url)
            domain = parsed.netloc.replace("www.", "").split(":")[0]
            return domain or "Reference"
        except Exception:
            return "Reference"

    def generate_remediation_backlog(
        self,
        vulnerabilities: list[tuple["Component", list["OSVVulnerability"]]],
    ) -> str:
        """Generate the remediation backlog table.

        Args:
            vulnerabilities: Mapping of components to their vulnerabilities.

        Returns:
            Remediation backlog as Markdown string.
        """
        from sbom_scanner.scorer.severity import calculate_severity_rating

        lines = [
            "## Remediation Backlog",
            "",
            "Use this checklist to track remediation progress:",
            "",
            "| Status | Package | Current Version | Fixed Version | Severity |",
            "|--------|---------|-----------------|---------------|----------|",
        ]

        # Collect all items
        items: list[dict[str, Any]] = []
        for component, vulns in vulnerabilities:
            for vuln in vulns:
                rating = calculate_severity_rating(vuln)
                badge = SeverityBadge.from_rating(rating)

                fixed_versions = vuln.get_fixed_versions()
                fixed_version = fixed_versions[0] if fixed_versions else "N/A"

                items.append({
                    "package": component.name,
                    "current_version": component.version or "N/A",
                    "fixed_version": fixed_version,
                    "severity_badge": badge,
                    "severity_value": rating.value,
                })

        # Sort by severity (highest first)
        items.sort(key=lambda x: x["severity_value"], reverse=True)

        for item in items:
            lines.append(
                f"| [ ] | {item['package']} | {item['current_version']} | "
                f"{item['fixed_version']} | {item['severity_badge']} |"
            )

        lines.append("")
        lines.append("**Instructions:**")
        lines.append("- Update each package to the recommended fixed version")
        lines.append("- Check off items as they are completed")
        lines.append("- Re-run the scanner to verify fixes")

        return "\n".join(lines)

    def _generate_no_vulnerabilities_section(self) -> str:
        """Generate section for when no vulnerabilities are found.

        Returns:
            No vulnerabilities message as Markdown string.
        """
        lines = [
            "## Vulnerability Analysis",
            "",
            "✅ **No known vulnerabilities found.**",
            "",
            "All scanned packages have been checked against the OSV vulnerability database "
            "and no known security issues were detected.",
            "",
            "### Recommendations",
            "",
            "1. **Stay Updated:** Continue monitoring for new vulnerabilities",
            "2. **Regular Scans:** Schedule periodic vulnerability scans",
            "3. **Dependency Management:** Keep dependencies current with latest versions",
        ]
        return "\n".join(lines)
