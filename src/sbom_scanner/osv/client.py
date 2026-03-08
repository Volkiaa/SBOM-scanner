"""OSV.dev API client implementation."""

from __future__ import annotations

import logging
import time
from typing import Any

import requests

from sbom_scanner.osv.models import (
    OSVPackage,
    OSVQuery,
    OSVQueryBatch,
    OSVResponse,
    OSVVulnerability,
)

logger = logging.getLogger(__name__)

# Ecosystem mappings from our internal names to OSV ecosystem names
ECOSYSTEM_MAPPING = {
    "npm": "npm",
    "pypi": "PyPI",
    "pip": "PyPI",
    "cargo": "crates.io",
    "maven": "Maven",
    "nuget": "NuGet",
}


class OSVError(Exception):
    """Base exception for OSV API errors."""

    pass


class OSVAPIError(OSVError):
    """Exception for OSV API HTTP errors."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class OSVRateLimitError(OSVAPIError):
    """Exception for rate limiting (HTTP 429)."""

    pass


class OSVUnavailableError(OSVAPIError):
    """Exception for API unavailability (HTTP 5xx, timeouts)."""

    pass


class OSVClient:
    """Client for querying OSV.dev API.

    Supports batch queries and handles rate limiting with exponential backoff.

    Attributes:
        base_url: Base URL for the OSV API.
        timeout: Request timeout in seconds.
        max_retries: Maximum number of retries for rate-limited requests.
        session: Requests session for connection pooling.
    """

    BASE_URL = "https://api.osv.dev/v1"
    DEFAULT_TIMEOUT = 30
    DEFAULT_MAX_RETRIES = 3
    BACKOFF_BASE = 2.0  # Base for exponential backoff

    def __init__(
        self,
        base_url: str | None = None,
        timeout: int = DEFAULT_TIMEOUT,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> None:
        """Initialize the OSV client.

        Args:
            base_url: Optional custom base URL for OSV API.
            timeout: Request timeout in seconds.
            max_retries: Maximum retry attempts for rate-limited requests.
        """
        self.base_url = base_url or self.BASE_URL
        self.timeout = timeout
        self.max_retries = max_retries
        self.session = requests.Session()

    def _make_request(
        self,
        method: str,
        endpoint: str,
        json_data: dict[str, Any] | None = None,
        retry_count: int = 0,
    ) -> dict[str, Any]:
        """Make an HTTP request to the OSV API with retry logic.

        Args:
            method: HTTP method (GET, POST).
            endpoint: API endpoint path (e.g., "/querybatch").
            json_data: Optional JSON payload for POST requests.
            retry_count: Current retry attempt number.

        Returns:
            Parsed JSON response as dictionary.

        Raises:
            OSVRateLimitError: When rate limited after max retries.
            OSVUnavailableError: When API is unavailable (5xx, timeout).
            OSVAPIError: For other API errors.
        """
        url = f"{self.base_url}{endpoint}"

        try:
            if method == "POST":
                response = self.session.post(
                    url,
                    json=json_data,
                    timeout=self.timeout,
                )
            else:
                response = self.session.get(url, timeout=self.timeout)

            # Handle rate limiting (429)
            if response.status_code == 429:
                if retry_count >= self.max_retries:
                    raise OSVRateLimitError(
                        f"OSV API rate limited after {self.max_retries} retries",
                        status_code=429,
                    )

                # Calculate exponential backoff delay
                delay = self.BACKOFF_BASE ** retry_count
                logger.warning(
                    "OSV API rate limited, retrying in %d seconds (attempt %d/%d)",
                    delay,
                    retry_count + 1,
                    self.max_retries,
                )
                time.sleep(delay)
                return self._make_request(method, endpoint, json_data, retry_count + 1)

            # Handle server errors (5xx)
            if response.status_code >= 500:
                raise OSVUnavailableError(
                    f"OSV API unavailable: HTTP {response.status_code}",
                    status_code=response.status_code,
                )

            # Handle client errors (4xx)
            if response.status_code >= 400:
                raise OSVAPIError(
                    f"OSV API error: HTTP {response.status_code} - {response.text}",
                    status_code=response.status_code,
                )

            response.raise_for_status()
            result: dict[str, Any] = response.json()
            return result

        except requests.exceptions.Timeout as e:
            raise OSVUnavailableError(f"OSV API timeout: {e}") from e

        except requests.exceptions.ConnectionError as e:
            raise OSVUnavailableError(f"OSV API connection error: {e}") from e

        except requests.exceptions.RequestException as e:
            raise OSVAPIError(f"OSV API request failed: {e}") from e

    def query_batch(
        self,
        queries: list[OSVQuery],
    ) -> OSVResponse:
        """Execute a batch query for multiple packages.

        Args:
            queries: List of OSVQuery objects to query.

        Returns:
            OSVResponse containing results for all queries (in same order).

        Raises:
            OSVRateLimitError: When rate limited after max retries.
            OSVUnavailableError: When API is unavailable.
        """
        if not queries:
            return OSVResponse(results=[])

        batch = OSVQueryBatch(queries=queries)
        data = self._make_request("POST", "/querybatch", batch.to_dict())
        return OSVResponse.from_dict(data)

    def get_vulnerability(self, vuln_id: str) -> OSVVulnerability:
        """Get full vulnerability details by ID.

        Args:
            vuln_id: Vulnerability ID (CVE, GHSA, PYSEC, etc.).

        Returns:
            Complete OSVVulnerability object.

        Raises:
            OSVUnavailableError: When API is unavailable.
            OSVAPIError: For other API errors.
        """
        data = self._make_request("GET", f"/vulns/{vuln_id}")
        return OSVVulnerability.from_dict(data)

    def query_package(
        self,
        name: str,
        version: str,
        ecosystem: str,
    ) -> list[OSVVulnerability]:
        """Query vulnerabilities for a single package.

        Convenience method for querying a single package.

        Args:
            name: Package name.
            version: Package version.
            ecosystem: Package ecosystem (npm, pypi, cargo, maven, nuget).

        Returns:
            List of vulnerabilities affecting the package.

        Raises:
            OSVRateLimitError: When rate limited.
            OSVUnavailableError: When API is unavailable.
        """
        osv_ecosystem = ECOSYSTEM_MAPPING.get(ecosystem.lower(), ecosystem)
        query = OSVQuery(
            package=OSVPackage(name=name, ecosystem=osv_ecosystem),
            version=version,
        )
        response = self.query_batch([query])

        if response.results:
            return response.results[0].vulnerabilities
        return []

    def query_packages(
        self,
        packages: list[tuple[str, str, str]],
    ) -> list[list[OSVVulnerability]]:
        """Query vulnerabilities for multiple packages using batch API.

        Args:
            packages: List of (name, version, ecosystem) tuples.

        Returns:
            List of vulnerability lists, one per input package (same order).

        Raises:
            OSVRateLimitError: When rate limited.
            OSVUnavailableError: When API is unavailable.
        """
        if not packages:
            return []

        queries = []
        for name, version, ecosystem in packages:
            osv_ecosystem = ECOSYSTEM_MAPPING.get(ecosystem.lower(), ecosystem)
            query = OSVQuery(
                package=OSVPackage(name=name, ecosystem=osv_ecosystem),
                version=version,
            )
            queries.append(query)

        response = self.query_batch(queries)

        # Return vulnerabilities in same order as input
        result = []
        for query_result in response.results:
            result.append(query_result.vulnerabilities)

        return result

    def query_components(
        self,
        components: list[Any],
    ) -> dict[str, list[OSVVulnerability]]:
        """Query vulnerabilities for SBOM components.

        Args:
            components: List of Component objects with name, version, ecosystem.

        Returns:
            Dictionary mapping component purl to its vulnerabilities.

        Raises:
            OSVRateLimitError: When rate limited.
            OSVUnavailableError: When API is unavailable.
        """
        if not components:
            return {}

        queries = []
        component_map: dict[int, Any] = {}  # Map index to component

        for idx, component in enumerate(components):
            if not component.version:
                continue

            ecosystem = getattr(component, "ecosystem", "")
            if not ecosystem:
                continue

            osv_ecosystem = ECOSYSTEM_MAPPING.get(ecosystem.lower(), ecosystem)
            query = OSVQuery(
                package=OSVPackage(name=component.name, ecosystem=osv_ecosystem),
                version=component.version,
            )
            queries.append(query)
            component_map[len(queries) - 1] = component

        if not queries:
            return {}

        response = self.query_batch(queries)

        # Map results back to components by purl
        result: dict[str, list[OSVVulnerability]] = {}
        for idx, query_result in enumerate(response.results):
            if idx in component_map:
                component = component_map[idx]
                result[component.purl] = query_result.vulnerabilities

        return result

    def close(self) -> None:
        """Close the HTTP session."""
        self.session.close()

    def __enter__(self) -> "OSVClient":
        """Context manager entry."""
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Context manager exit."""
        self.close()
