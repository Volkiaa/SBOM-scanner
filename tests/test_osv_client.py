"""Tests for OSV.dev API client."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from sbom_scanner.osv.client import (
    ECOSYSTEM_MAPPING,
    OSVAPIError,
    OSVClient,
    OSVRateLimitError,
    OSVUnavailableError,
)
from sbom_scanner.osv.models import (
    AffectedRange,
    OSVPackage,
    OSVQuery,
    OSVVulnerability,
    Severity,
)


class TestEcosystemMapping:
    """Test ecosystem name mapping."""

    def test_npm_mapping(self) -> None:
        """npm ecosystem maps correctly."""
        assert ECOSYSTEM_MAPPING["npm"] == "npm"

    def test_pypi_mapping(self) -> None:
        """pypi/pip ecosystems map to PyPI."""
        assert ECOSYSTEM_MAPPING["pypi"] == "PyPI"
        assert ECOSYSTEM_MAPPING["pip"] == "PyPI"

    def test_cargo_mapping(self) -> None:
        """cargo ecosystem maps to crates.io."""
        assert ECOSYSTEM_MAPPING["cargo"] == "crates.io"

    def test_maven_mapping(self) -> None:
        """maven ecosystem maps correctly."""
        assert ECOSYSTEM_MAPPING["maven"] == "Maven"

    def test_nuget_mapping(self) -> None:
        """nuget ecosystem maps correctly."""
        assert ECOSYSTEM_MAPPING["nuget"] == "NuGet"


class TestOSVModels:
    """Test OSV data models."""

    def test_osv_package_to_dict(self) -> None:
        """OSVPackage converts to correct dictionary."""
        pkg = OSVPackage(name="lodash", ecosystem="npm", purl="pkg:npm/lodash@4.17.20")
        data = pkg.to_dict()
        assert data["name"] == "lodash"
        assert data["ecosystem"] == "npm"
        assert data["purl"] == "pkg:npm/lodash@4.17.20"

    def test_osv_package_to_dict_no_purl(self) -> None:
        """OSVPackage converts to dict without purl."""
        pkg = OSVPackage(name="requests", ecosystem="PyPI")
        data = pkg.to_dict()
        assert "purl" not in data
        assert data["name"] == "requests"
        assert data["ecosystem"] == "PyPI"

    def test_osv_query_to_dict(self) -> None:
        """OSVQuery converts to correct dictionary."""
        pkg = OSVPackage(name="lodash", ecosystem="npm")
        query = OSVQuery(package=pkg, version="4.17.20")
        data = query.to_dict()
        assert data["package"]["name"] == "lodash"
        assert data["package"]["ecosystem"] == "npm"
        assert data["version"] == "4.17.20"

    def test_severity_cvss_parsing(self) -> None:
        """Severity parses numeric score correctly."""
        sev = Severity(type="CVSS_V3", score="7.5")
        assert sev.cvss_score == 7.5

    def test_severity_vector_parsing(self) -> None:
        """Severity handles CVSS vector (no numeric extraction)."""
        sev = Severity(type="CVSS_V3", score="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        assert sev.cvss_score is None  # We don't parse the vector

    def test_affected_range_parsing(self) -> None:
        """AffectedRange extracts introduced and fixed versions."""
        events = [{"introduced": "0"}, {"fixed": "4.17.21"}]
        rng = AffectedRange(type="SEMVER", events=events)
        assert rng.get_introduced() == "0"
        assert rng.get_fixed() == "4.17.21"

    def test_vulnerability_extract_cve(self) -> None:
        """Extract CVE IDs from vulnerability aliases."""
        vuln = OSVVulnerability(
            id="GHSA-1234",
            aliases=["CVE-2021-1234", "GHSA-1234", "PYSEC-2021-1"],
        )
        cves = vuln.extract_cve_ids()
        assert "CVE-2021-1234" in cves
        assert "GHSA-1234" not in cves
        assert "PYSEC-2021-1" not in cves

    def test_vulnerability_extract_ghsa(self) -> None:
        """Extract GHSA IDs from vulnerability aliases."""
        vuln = OSVVulnerability(
            id="CVE-2021-1234",
            aliases=["CVE-2021-1234", "GHSA-1234-5678", "GHSA-abcd-efgh"],
        )
        ghsas = vuln.extract_ghsa_ids()
        assert "GHSA-1234-5678" in ghsas
        assert "GHSA-abcd-efgh" in ghsas
        assert "CVE-2021-1234" not in ghsas

    def test_vulnerability_extract_pysec(self) -> None:
        """Extract PYSEC IDs from vulnerability aliases."""
        vuln = OSVVulnerability(
            id="GHSA-1234",
            aliases=["PYSEC-2021-1", "PYSEC-2022-42", "CVE-2021-1234"],
        )
        pysecs = vuln.extract_pysec_ids()
        assert "PYSEC-2021-1" in pysecs
        assert "PYSEC-2022-42" in pysecs
        assert "CVE-2021-1234" not in pysecs

    def test_vulnerability_extract_rustsec(self) -> None:
        """Extract RUSTSEC IDs from vulnerability aliases."""
        vuln = OSVVulnerability(
            id="GHSA-1234",
            aliases=["RUSTSEC-2021-001", "CVE-2021-1234"],
        )
        rustsecs = vuln.extract_rustsec_ids()
        assert "RUSTSEC-2021-001" in rustsecs
        assert "CVE-2021-1234" not in rustsecs

    def test_vulnerability_get_all_ids(self) -> None:
        """Get all ID types from vulnerability."""
        vuln = OSVVulnerability(
            id="OSV-123",
            aliases=[
                "CVE-2021-1234",
                "GHSA-1234",
                "PYSEC-2021-1",
                "RUSTSEC-2021-001",
                "OSV-123",
            ],
        )
        all_ids = vuln.get_all_ids()
        assert "CVE-2021-1234" in all_ids["cve"]
        assert "GHSA-1234" in all_ids["ghsa"]
        assert "PYSEC-2021-1" in all_ids["pysec"]
        assert "RUSTSEC-2021-001" in all_ids["rustsec"]
        assert "OSV-123" in all_ids["other"]

    def test_vulnerability_cvss_from_severity(self) -> None:
        """Extract CVSS score from severity field."""
        vuln = OSVVulnerability(
            id="TEST-1",
            severity=[Severity(type="CVSS_V3", score="8.5")],
        )
        assert vuln.get_cvss_score() == 8.5

    def test_vulnerability_cvss_from_database_specific(self) -> None:
        """Extract CVSS score from database_specific severity."""
        vuln = OSVVulnerability(
            id="TEST-1",
            affected=[{"database_specific": {"severity": "HIGH"}}],
        )
        # HIGH maps to 7.5
        assert vuln.get_cvss_score() == 7.5

    def test_vulnerability_severity_label_from_cvss(self) -> None:
        """Get severity label from CVSS score."""
        vuln = OSVVulnerability(
            id="TEST-1",
            severity=[Severity(type="CVSS_V3", score="9.5")],
        )
        assert vuln.get_severity_label() == "CRITICAL"

    def test_vulnerability_severity_label_from_db_specific(self) -> None:
        """Get severity label from database_specific."""
        vuln = OSVVulnerability(
            id="TEST-1",
            affected=[{"database_specific": {"severity": "MODERATE"}}],
        )
        # MODERATE maps to MEDIUM in our system
        assert vuln.get_severity_label() == "MEDIUM"

    def test_vulnerability_severity_label_unknown(self) -> None:
        """Get UNKNOWN severity when no data available."""
        vuln = OSVVulnerability(id="TEST-1")
        assert vuln.get_severity_label() == "UNKNOWN"

    def test_vulnerability_from_dict(self) -> None:
        """Create OSVVulnerability from API response dict."""
        data = {
            "id": "GHSA-1234",
            "summary": "Test vulnerability",
            "details": "Detailed description",
            "modified": "2023-01-01T00:00:00Z",
            "published": "2023-01-01T00:00:00Z",
            "aliases": ["CVE-2023-1234"],
            "severity": [{"type": "CVSS_V3", "score": "7.5"}],
            "affected": [
                {
                    "package": {"name": "test-pkg", "ecosystem": "npm"},
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [
                                {"introduced": "0"},
                                {"fixed": "1.0.0"},
                            ],
                        }
                    ],
                }
            ],
        }
        vuln = OSVVulnerability.from_dict(data)
        assert vuln.id == "GHSA-1234"
        assert vuln.summary == "Test vulnerability"
        assert vuln.get_cvss_score() == 7.5


class TestOSVClientInit:
    """Test OSVClient initialization."""

    def test_default_init(self) -> None:
        """Client initializes with defaults."""
        client = OSVClient()
        assert client.base_url == "https://api.osv.dev/v1"
        assert client.timeout == 30
        assert client.max_retries == 3

    def test_custom_init(self) -> None:
        """Client initializes with custom values."""
        client = OSVClient(
            base_url="https://custom.osv.dev/v1",
            timeout=60,
            max_retries=5,
        )
        assert client.base_url == "https://custom.osv.dev/v1"
        assert client.timeout == 60
        assert client.max_retries == 5

    def test_context_manager(self) -> None:
        """Client works as context manager."""
        with OSVClient() as client:
            assert client.base_url == "https://api.osv.dev/v1"


class TestOSVClientQueryBatch:
    """Test batch query functionality."""

    def test_empty_batch(self) -> None:
        """Empty batch returns empty response."""
        client = OSVClient()
        response = client.query_batch([])
        assert response.results == []

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_batch_query_success(self, mock_post: MagicMock) -> None:
        """Successful batch query returns vulnerabilities."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "results": [
                {
                    "vulns": [
                        {"id": "GHSA-1234", "modified": "2023-01-01T00:00:00Z"},
                    ]
                },
                {"vulns": []},
            ]
        }
        mock_post.return_value = mock_response

        client = OSVClient()
        queries = [
            OSVQuery(package=OSVPackage(name="lodash", ecosystem="npm"), version="4.17.20"),
            OSVQuery(package=OSVPackage(name="express", ecosystem="npm"), version="4.18.0"),
        ]
        response = client.query_batch(queries)

        assert len(response.results) == 2
        assert len(response.results[0].vulnerabilities) == 1
        assert response.results[0].vulnerabilities[0].id == "GHSA-1234"
        assert len(response.results[1].vulnerabilities) == 0

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_batch_query_matches_input_order(self, mock_post: MagicMock) -> None:
        """Batch query results match input order."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "results": [
                {"vulns": [{"id": "FIRST", "modified": "2023-01-01T00:00:00Z"}]},
                {"vulns": [{"id": "SECOND", "modified": "2023-01-01T00:00:00Z"}]},
            ]
        }
        mock_post.return_value = mock_response

        client = OSVClient()
        queries = [
            OSVQuery(package=OSVPackage(name="pkg1", ecosystem="npm"), version="1.0.0"),
            OSVQuery(package=OSVPackage(name="pkg2", ecosystem="npm"), version="2.0.0"),
        ]
        response = client.query_batch(queries)

        assert response.results[0].vulnerabilities[0].id == "FIRST"
        assert response.results[1].vulnerabilities[0].id == "SECOND"


class TestOSVClientErrorHandling:
    """Test error handling for API failures."""

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_rate_limit_with_retry(self, mock_post: MagicMock) -> None:
        """Rate limit triggers exponential backoff retry."""
        # First call returns 429, second succeeds
        mock_response_429 = MagicMock()
        mock_response_429.status_code = 429

        mock_response_200 = MagicMock()
        mock_response_200.status_code = 200
        mock_response_200.json.return_value = {"results": [{"vulns": []}]}

        mock_post.side_effect = [mock_response_429, mock_response_200]

        client = OSVClient()
        queries = [OSVQuery(package=OSVPackage(name="test", ecosystem="npm"), version="1.0.0")]

        with patch("time.sleep") as mock_sleep:
            response = client.query_batch(queries)
            # Should sleep with exponential backoff: 2^0 = 1 second
            mock_sleep.assert_called_once_with(1.0)

        assert len(response.results) == 1

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_rate_limit_exceeded(self, mock_post: MagicMock) -> None:
        """Rate limit exceeded after max retries raises exception."""
        mock_response = MagicMock()
        mock_response.status_code = 429
        mock_post.return_value = mock_response

        client = OSVClient(max_retries=2)
        queries = [OSVQuery(package=OSVPackage(name="test", ecosystem="npm"), version="1.0.0")]

        with pytest.raises(OSVRateLimitError) as exc_info:
            with patch("time.sleep"):  # Skip actual sleep
                client.query_batch(queries)

        assert "rate limited after 2 retries" in str(exc_info.value)
        assert exc_info.value.status_code == 429

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_server_error_500(self, mock_post: MagicMock) -> None:
        """Server error (5xx) raises OSVUnavailableError."""
        mock_response = MagicMock()
        mock_response.status_code = 503
        mock_post.return_value = mock_response

        client = OSVClient()
        queries = [OSVQuery(package=OSVPackage(name="test", ecosystem="npm"), version="1.0.0")]

        with pytest.raises(OSVUnavailableError) as exc_info:
            client.query_batch(queries)

        assert "unavailable" in str(exc_info.value).lower()
        assert exc_info.value.status_code == 503

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_server_error_502(self, mock_post: MagicMock) -> None:
        """Bad gateway (502) raises OSVUnavailableError."""
        mock_response = MagicMock()
        mock_response.status_code = 502
        mock_post.return_value = mock_response

        client = OSVClient()
        queries = [OSVQuery(package=OSVPackage(name="test", ecosystem="npm"), version="1.0.0")]

        with pytest.raises(OSVUnavailableError) as exc_info:
            client.query_batch(queries)

        assert exc_info.value.status_code == 502

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_timeout_error(self, mock_post: MagicMock) -> None:
        """Timeout raises OSVUnavailableError."""
        from requests.exceptions import Timeout

        mock_post.side_effect = Timeout("Request timed out")

        client = OSVClient()
        queries = [OSVQuery(package=OSVPackage(name="test", ecosystem="npm"), version="1.0.0")]

        with pytest.raises(OSVUnavailableError) as exc_info:
            client.query_batch(queries)

        assert "timeout" in str(exc_info.value).lower()

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_connection_error(self, mock_post: MagicMock) -> None:
        """Connection error raises OSVUnavailableError."""
        from requests.exceptions import ConnectionError

        mock_post.side_effect = ConnectionError("Connection refused")

        client = OSVClient()
        queries = [OSVQuery(package=OSVPackage(name="test", ecosystem="npm"), version="1.0.0")]

        with pytest.raises(OSVUnavailableError) as exc_info:
            client.query_batch(queries)

        assert "connection" in str(exc_info.value).lower()

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_client_error_400(self, mock_post: MagicMock) -> None:
        """Client error (4xx) raises OSVAPIError."""
        mock_response = MagicMock()
        mock_response.status_code = 400
        mock_response.text = "Bad Request"
        mock_post.return_value = mock_response

        client = OSVClient()
        queries = [OSVQuery(package=OSVPackage(name="test", ecosystem="npm"), version="1.0.0")]

        with pytest.raises(OSVAPIError) as exc_info:
            client.query_batch(queries)

        assert exc_info.value.status_code == 400


class TestOSVClientQueryPackage:
    """Test single package query convenience method."""

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_query_npm_package(self, mock_post: MagicMock) -> None:
        """Query npm package with correct ecosystem mapping."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "results": [{"vulns": [{"id": "GHSA-1234", "modified": "2023-01-01T00:00:00Z"}]}]
        }
        mock_post.return_value = mock_response

        client = OSVClient()
        vulns = client.query_package("lodash", "4.17.20", "npm")

        # Verify the request was made with correct ecosystem
        call_args = mock_post.call_args
        json_data = call_args.kwargs.get("json") or call_args[1].get("json")
        assert json_data["queries"][0]["package"]["ecosystem"] == "npm"
        assert len(vulns) == 1
        assert vulns[0].id == "GHSA-1234"

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_query_pypi_package(self, mock_post: MagicMock) -> None:
        """Query PyPI package with correct ecosystem mapping."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"results": [{"vulns": []}]}
        mock_post.return_value = mock_response

        client = OSVClient()
        client.query_package("requests", "2.25.0", "pypi")

        call_args = mock_post.call_args
        json_data = call_args.kwargs.get("json") or call_args[1].get("json")
        assert json_data["queries"][0]["package"]["ecosystem"] == "PyPI"

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_query_cargo_package(self, mock_post: MagicMock) -> None:
        """Query Cargo package with correct ecosystem mapping."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"results": [{"vulns": []}]}
        mock_post.return_value = mock_response

        client = OSVClient()
        client.query_package("serde", "1.0.0", "cargo")

        call_args = mock_post.call_args
        json_data = call_args.kwargs.get("json") or call_args[1].get("json")
        assert json_data["queries"][0]["package"]["ecosystem"] == "crates.io"

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_query_maven_package(self, mock_post: MagicMock) -> None:
        """Query Maven package with correct ecosystem mapping."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"results": [{"vulns": []}]}
        mock_post.return_value = mock_response

        client = OSVClient()
        client.query_package("org.apache.logging.log4j:log4j-core", "2.14.0", "maven")

        call_args = mock_post.call_args
        json_data = call_args.kwargs.get("json") or call_args[1].get("json")
        assert json_data["queries"][0]["package"]["ecosystem"] == "Maven"

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_query_nuget_package(self, mock_post: MagicMock) -> None:
        """Query NuGet package with correct ecosystem mapping."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"results": [{"vulns": []}]}
        mock_post.return_value = mock_response

        client = OSVClient()
        client.query_package("Newtonsoft.Json", "12.0.1", "nuget")

        call_args = mock_post.call_args
        json_data = call_args.kwargs.get("json") or call_args[1].get("json")
        assert json_data["queries"][0]["package"]["ecosystem"] == "NuGet"


class TestOSVClientQueryPackages:
    """Test batch packages query method."""

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_query_multiple_packages(self, mock_post: MagicMock) -> None:
        """Query multiple packages in batch."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "results": [
                {"vulns": [{"id": "VULN-1", "modified": "2023-01-01T00:00:00Z"}]},
                {"vulns": [{"id": "VULN-2", "modified": "2023-01-01T00:00:00Z"}]},
            ]
        }
        mock_post.return_value = mock_response

        client = OSVClient()
        packages = [
            ("lodash", "4.17.20", "npm"),
            ("express", "4.18.0", "npm"),
        ]
        results = client.query_packages(packages)

        assert len(results) == 2
        assert results[0][0].id == "VULN-1"
        assert results[1][0].id == "VULN-2"

    def test_query_empty_packages(self) -> None:
        """Query empty package list returns empty results."""
        client = OSVClient()
        results = client.query_packages([])
        assert results == []


class TestOSVClientQueryComponents:
    """Test query for SBOM components."""

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_query_components(self, mock_post: MagicMock) -> None:
        """Query vulnerabilities for SBOM components."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "results": [
                {"vulns": [{"id": "VULN-1", "modified": "2023-01-01T00:00:00Z"}]},
                {"vulns": []},
            ]
        }
        mock_post.return_value = mock_response

        # Mock components
        component1 = MagicMock()
        component1.name = "lodash"
        component1.version = "4.17.20"
        component1.ecosystem = "npm"
        component1.purl = "pkg:npm/lodash@4.17.20"

        component2 = MagicMock()
        component2.name = "express"
        component2.version = "4.18.0"
        component2.ecosystem = "npm"
        component2.purl = "pkg:npm/express@4.18.0"

        client = OSVClient()
        result = client.query_components([component1, component2])

        assert "pkg:npm/lodash@4.17.20" in result
        assert "pkg:npm/express@4.18.0" in result
        assert len(result["pkg:npm/lodash@4.17.20"]) == 1
        assert len(result["pkg:npm/express@4.18.0"]) == 0

    def test_query_empty_components(self) -> None:
        """Query empty component list returns empty dict."""
        client = OSVClient()
        result = client.query_components([])
        assert result == {}

    def test_query_components_without_version(self) -> None:
        """Components without version are skipped."""
        component = MagicMock()
        component.name = "test"
        component.version = None
        component.ecosystem = "npm"

        client = OSVClient()
        result = client.query_components([component])
        assert result == {}

    def test_query_components_without_ecosystem(self) -> None:
        """Components without ecosystem are skipped."""
        component = MagicMock()
        component.name = "test"
        component.version = "1.0.0"
        component.ecosystem = ""

        client = OSVClient()
        result = client.query_components([component])
        assert result == {}


class TestOSVClientGetVulnerability:
    """Test getting full vulnerability details."""

    @patch("sbom_scanner.osv.client.requests.Session.get")
    def test_get_vulnerability_success(self, mock_get: MagicMock) -> None:
        """Successfully get full vulnerability details."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "id": "GHSA-1234",
            "summary": "Test vulnerability",
            "details": "Detailed description here",
            "modified": "2023-01-01T00:00:00Z",
            "published": "2023-01-01T00:00:00Z",
            "aliases": ["CVE-2023-1234"],
            "severity": [{"type": "CVSS_V3", "score": "7.5"}],
            "affected": [
                {
                    "package": {"name": "test-pkg", "ecosystem": "npm"},
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [{"introduced": "0"}, {"fixed": "1.0.0"}],
                        }
                    ],
                }
            ],
        }
        mock_get.return_value = mock_response

        client = OSVClient()
        vuln = client.get_vulnerability("GHSA-1234")

        assert vuln.id == "GHSA-1234"
        assert vuln.summary == "Test vulnerability"
        assert vuln.get_cvss_score() == 7.5

    @patch("sbom_scanner.osv.client.requests.Session.get")
    def test_get_vulnerability_not_found(self, mock_get: MagicMock) -> None:
        """404 error when vulnerability not found."""
        mock_response = MagicMock()
        mock_response.status_code = 404
        mock_response.text = "Not found"
        mock_get.return_value = mock_response

        client = OSVClient()

        with pytest.raises(OSVAPIError) as exc_info:
            client.get_vulnerability("INVALID-ID")

        assert exc_info.value.status_code == 404


class TestOSVClientExponentialBackoff:
    """Test exponential backoff behavior."""

    @patch("sbom_scanner.osv.client.requests.Session.post")
    def test_exponential_backoff_delays(self, mock_post: MagicMock) -> None:
        """Verify exponential backoff delays are correct."""
        mock_response_429 = MagicMock()
        mock_response_429.status_code = 429

        mock_response_200 = MagicMock()
        mock_response_200.status_code = 200
        mock_response_200.json.return_value = {"results": [{"vulns": []}]}

        # 3 failures then success
        mock_post.side_effect = [
            mock_response_429,
            mock_response_429,
            mock_response_429,
            mock_response_200,
        ]

        client = OSVClient(max_retries=3)
        queries = [OSVQuery(package=OSVPackage(name="test", ecosystem="npm"), version="1.0.0")]

        with patch("time.sleep") as mock_sleep:
            client.query_batch(queries)

            # Verify exponential backoff: 2^0=1, 2^1=2, 2^2=4
            assert mock_sleep.call_count == 3
            mock_sleep.assert_any_call(1.0)  # First retry
            mock_sleep.assert_any_call(2.0)  # Second retry
            mock_sleep.assert_any_call(4.0)  # Third retry
