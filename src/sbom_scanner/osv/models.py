"""Data models for OSV API responses."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class OSVPackage:
    """Package information in OSV format."""

    name: str
    ecosystem: str
    purl: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for API requests."""
        result: dict[str, Any] = {"name": self.name, "ecosystem": self.ecosystem}
        if self.purl:
            result["purl"] = self.purl
        return result


@dataclass
class OSVQuery:
    """A single OSV query for a package/version."""

    package: OSVPackage
    version: str
    page_token: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for API requests."""
        result: dict[str, Any] = {
            "package": self.package.to_dict(),
            "version": self.version,
        }
        if self.page_token:
            result["page_token"] = self.page_token
        return result


@dataclass
class OSVQueryBatch:
    """Batch of OSV queries."""

    queries: list[OSVQuery]

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for API requests."""
        return {"queries": [q.to_dict() for q in self.queries]}


@dataclass
class Severity:
    """Severity information from OSV."""

    type: str  # CVSS_V3, CVSS_V4, etc.
    score: str  # CVSS vector string or score

    @property
    def cvss_score(self) -> float | None:
        """Extract numeric CVSS score if available."""
        # Try to parse as a numeric score first
        try:
            return float(self.score)
        except ValueError:
            pass

        # Try to extract from CVSS vector (e.g., CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)
        # For CVSS v3, we can calculate from the vector, but that's complex
        # Instead, we'll rely on the severity field in affected packages
        return None


@dataclass
class AffectedRange:
    """Affected version range information."""

    type: str  # GIT, SEMVER, ECOSYSTEM
    events: list[dict[str, str]]  # [{"introduced": "0"}, {"fixed": "1.0.0"}]
    repo: str | None = None  # For GIT type

    def get_introduced(self) -> str | None:
        """Get the introduced version."""
        for event in self.events:
            if "introduced" in event:
                return event["introduced"]
        return None

    def get_fixed(self) -> str | None:
        """Get the fixed version."""
        for event in self.events:
            if "fixed" in event:
                return event["fixed"]
        return None


@dataclass
class OSVVulnerability:
    """Complete vulnerability information from OSV."""

    id: str
    summary: str | None = None
    details: str | None = None
    modified: str | None = None
    published: str | None = None
    aliases: list[str] = field(default_factory=list)
    related: list[str] = field(default_factory=list)
    affected: list[dict[str, Any]] = field(default_factory=list)
    severity: list[Severity] = field(default_factory=list)
    references: list[dict[str, str]] = field(default_factory=list)
    schema_version: str = "1.4.0"

    def extract_cve_ids(self) -> list[str]:
        """Extract CVE IDs from aliases."""
        return [alias for alias in self.aliases if alias.startswith("CVE-")]

    def extract_ghsa_ids(self) -> list[str]:
        """Extract GHSA IDs from aliases."""
        return [alias for alias in self.aliases if alias.startswith("GHSA-")]

    def extract_pysec_ids(self) -> list[str]:
        """Extract PYSEC IDs from aliases."""
        return [alias for alias in self.aliases if alias.startswith("PYSEC-")]

    def extract_rustsec_ids(self) -> list[str]:
        """Extract RUSTSEC IDs from aliases."""
        return [alias for alias in self.aliases if alias.startswith("RUSTSEC-")]

    def get_all_ids(self) -> dict[str, list[str]]:
        """Get all ID types."""
        return {
            "cve": self.extract_cve_ids(),
            "ghsa": self.extract_ghsa_ids(),
            "pysec": self.extract_pysec_ids(),
            "rustsec": self.extract_rustsec_ids(),
            "other": [
                alias
                for alias in self.aliases
                if not any(
                    alias.startswith(prefix)
                    for prefix in ["CVE-", "GHSA-", "PYSEC-", "RUSTSEC-"]
                )
            ],
        }

    def get_cvss_score(self) -> float | None:
        """Get CVSS score from severity information."""
        for sev in self.severity:
            score = sev.cvss_score
            if score is not None:
                return score

        # Fallback: try to get from affected[].database_specific.severity
        # Many ecosystems store severity there
        for aff in self.affected:
            db_specific = aff.get("database_specific", {})
            if "severity" in db_specific:
                severity_str = db_specific["severity"]
                # Map severity labels to approximate scores
                severity_map = {
                    "CRITICAL": 9.0,
                    "HIGH": 7.5,
                    "MODERATE": 5.5,  # GitHub uses MODERATE
                    "MEDIUM": 5.5,
                    "LOW": 2.0,
                    "NONE": 0.0,
                }
                if severity_str.upper() in severity_map:
                    return severity_map[severity_str.upper()]

        return None

    def get_severity_label(self) -> str:
        """Get severity label based on CVSS score or database-specific severity."""
        cvss = self.get_cvss_score()
        if cvss is not None:
            if cvss >= 9.0:
                return "CRITICAL"
            elif cvss >= 7.0:
                return "HIGH"
            elif cvss >= 4.0:
                return "MEDIUM"
            elif cvss > 0.0:
                return "LOW"
            return "NONE"

        # Try database_specific severity
        for aff in self.affected:
            db_specific = aff.get("database_specific", {})
            if "severity" in db_specific:
                severity_value = db_specific["severity"]
                if isinstance(severity_value, str):
                    return severity_value.upper()

        return "UNKNOWN"

    def get_affected_ranges(self) -> list[AffectedRange]:
        """Extract affected version ranges."""
        ranges = []
        for aff in self.affected:
            for rng in aff.get("ranges", []):
                ranges.append(
                    AffectedRange(
                        type=rng.get("type", "ECOSYSTEM"),
                        events=rng.get("events", []),
                        repo=rng.get("repo"),
                    )
                )
        return ranges

    def get_fixed_versions(self) -> list[str]:
        """Get list of fixed versions."""
        fixed = []
        for aff in self.affected:
            for rng in aff.get("ranges", []):
                for event in rng.get("events", []):
                    if "fixed" in event:
                        fixed.append(event["fixed"])
        return fixed

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "OSVVulnerability":
        """Create from API response dictionary."""
        severity_list = []
        for sev in data.get("severity", []):
            severity_list.append(Severity(type=sev.get("type", ""), score=sev.get("score", "")))

        return cls(
            id=data.get("id", ""),
            summary=data.get("summary"),
            details=data.get("details"),
            modified=data.get("modified"),
            published=data.get("published"),
            aliases=data.get("aliases", []),
            related=data.get("related", []),
            affected=data.get("affected", []),
            severity=severity_list,
            references=data.get("references", []),
            schema_version=data.get("schema_version", "1.4.0"),
        )


@dataclass
class OSVQueryResult:
    """Result of a single OSV query (from batch response)."""

    vulnerabilities: list[OSVVulnerability]
    next_page_token: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "OSVQueryResult":
        """Create from API response dictionary."""
        vulns = []
        for vuln_data in data.get("vulns", []):
            # For batch query, we only get id and modified
            # Full details require separate API call
            vulns.append(
                OSVVulnerability(
                    id=vuln_data.get("id", ""),
                    modified=vuln_data.get("modified"),
                )
            )

        return cls(
            vulnerabilities=vulns,
            next_page_token=data.get("next_page_token"),
        )


@dataclass
class OSVResponse:
    """Complete response from OSV batch query."""

    results: list[OSVQueryResult]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "OSVResponse":
        """Create from API response dictionary."""
        results = []
        for result_data in data.get("results", []):
            results.append(OSVQueryResult.from_dict(result_data))

        return cls(results=results)
