"""SQLite cache for vulnerability data.

This module provides a SQLite-based cache for OSV vulnerability query results,
with configurable TTL, cache statistics, and clear operations.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sbom_scanner.osv.models import OSVVulnerability, Severity

logger = logging.getLogger(__name__)

# Cache format version for compatibility checking
CACHE_FORMAT_VERSION = "1.0"

# Default cache location
DEFAULT_CACHE_DIR = Path.home() / ".sbom"
DEFAULT_CACHE_PATH = DEFAULT_CACHE_DIR / "vulnerability_cache.db"

# Default TTL in hours
DEFAULT_TTL_HOURS = 24


@dataclass
class CacheStats:
    """Statistics about the cache."""

    package_count: int
    vulnerability_count: int
    database_size_bytes: int
    database_path: str
    oldest_entry: datetime | None
    newest_entry: datetime | None

    def __str__(self) -> str:
        """Human-readable string representation."""
        size_mb = self.database_size_bytes / (1024 * 1024)
        lines = [
            f"Cache Statistics ({self.database_path}):",
            f"  Packages cached: {self.package_count}",
            f"  Vulnerabilities cached: {self.vulnerability_count}",
            f"  Database size: {size_mb:.2f} MB",
        ]

        if self.oldest_entry:
            lines.append(f"  Oldest entry: {self.oldest_entry.isoformat()}")
        if self.newest_entry:
            lines.append(f"  Newest entry: {self.newest_entry.isoformat()}")

        return "\n".join(lines)


@dataclass
class CacheLookupResult:
    """Result of a cache lookup operation."""

    vulnerabilities: list[OSVVulnerability]
    cache_hit: bool
    is_expired: bool


class VulnerabilityCache:
    """SQLite cache for OSV vulnerability data.

    This class provides methods to store and retrieve vulnerability data
    from a SQLite database, with automatic expiration based on TTL.

    Attributes:
        db_path: Path to the SQLite database file.
        default_ttl_hours: Default TTL for cache entries in hours.
        conn: SQLite database connection.
    """

    def __init__(
        self,
        db_path: str | None = None,
        default_ttl_hours: int = DEFAULT_TTL_HOURS,
    ) -> None:
        """Initialize the vulnerability cache.

        Args:
            db_path: Path to the SQLite database file. If None, uses default
                location at ~/.sbom/vulnerability_cache.db.
            default_ttl_hours: Default time-to-live for cache entries in hours.
        """
        self.db_path = Path(db_path) if db_path else DEFAULT_CACHE_PATH
        self.default_ttl_hours = default_ttl_hours
        self.conn: sqlite3.Connection | None = None

        self._init_database()

    def _init_database(self) -> None:
        """Initialize the database connection and schema.

        Creates the database file, tables, and indexes if they don't exist.
        Handles corrupted databases by recreating them.
        """
        # Ensure parent directory exists
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        try:
            self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            self.conn.row_factory = sqlite3.Row

            # Check if database is valid and has correct schema
            if not self._is_valid_database():
                logger.warning("Cache database corrupted or invalid, recreating...")
                self._close_connection()
                # Remove corrupted file
                if self.db_path.exists():
                    self.db_path.unlink()
                # Reconnect to create fresh database
                self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
                self.conn.row_factory = sqlite3.Row

            self._create_schema()
            self._record_metadata()

        except sqlite3.Error as e:
            logger.error(f"Failed to initialize cache database: {e}")
            raise

    def _is_valid_database(self) -> bool:
        """Check if the database is valid and has the expected schema.

        Returns:
            True if database is valid, False otherwise.
        """
        try:
            cursor = self.conn.cursor()
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = {row[0] for row in cursor.fetchall()}

            required_tables = {
                "packages",
                "vulnerabilities",
                "package_vulnerabilities",
                "query_metadata",
            }

            return required_tables.issubset(tables)

        except sqlite3.Error:
            return False

    def _close_connection(self) -> None:
        """Close the database connection safely."""
        if self.conn:
            try:
                self.conn.close()
            except sqlite3.Error:
                pass
            self.conn = None

    def _create_schema(self) -> None:
        """Create the database schema."""
        cursor = self.conn.cursor()

        # Packages table - stores package identifiers and query timestamps
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS packages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                purl TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                version TEXT NOT NULL,
                ecosystem TEXT NOT NULL,
                queried_at TEXT NOT NULL
            )
        """)

        # Vulnerabilities table - stores vulnerability details
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vuln_id TEXT UNIQUE NOT NULL,
                data TEXT NOT NULL
            )
        """)

        # Package-Vulnerability junction table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS package_vulnerabilities (
                package_id INTEGER NOT NULL,
                vulnerability_id INTEGER NOT NULL,
                PRIMARY KEY (package_id, vulnerability_id),
                FOREIGN KEY (package_id) REFERENCES packages(id) ON DELETE CASCADE,
                FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id) ON DELETE CASCADE
            )
        """)

        # Query metadata table - stores cache metadata
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS query_metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)

        # Create indexes for performance
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_packages_lookup
            ON packages(purl, queried_at)
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_vuln_id
            ON vulnerabilities(vuln_id)
        """)

        self.conn.commit()

    def _record_metadata(self) -> None:
        """Record cache metadata."""
        cursor = self.conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO query_metadata (key, value)
            VALUES (?, ?)
            """,
            ("format_version", CACHE_FORMAT_VERSION),
        )
        self.conn.commit()

    def _parse_purl(self, purl: str) -> tuple[str, str, str]:
        """Parse a package URL into components.

        Args:
            purl: Package URL in format pkg:ecosystem/name@version.

        Returns:
            Tuple of (ecosystem, name, version).
        """
        # Remove 'pkg:' prefix
        if purl.startswith("pkg:"):
            purl = purl[4:]

        # Parse ecosystem/name@version
        if "/" in purl:
            ecosystem, rest = purl.split("/", 1)
        else:
            ecosystem = "unknown"
            rest = purl

        if "@" in rest:
            name, version = rest.rsplit("@", 1)
        else:
            name = rest
            version = ""

        return ecosystem, name, version

    def _vulnerability_to_dict(self, vuln: OSVVulnerability) -> dict[str, Any]:
        """Convert vulnerability to dictionary for serialization.

        Args:
            vuln: Vulnerability to convert.

        Returns:
            Dictionary representation of the vulnerability.
        """
        return {
            "id": vuln.id,
            "summary": vuln.summary,
            "details": vuln.details,
            "modified": vuln.modified,
            "published": vuln.published,
            "aliases": vuln.aliases,
            "related": vuln.related,
            "affected": vuln.affected,
            "severity": [
                {"type": s.type, "score": s.score} for s in vuln.severity
            ],
            "references": vuln.references,
            "schema_version": vuln.schema_version,
        }

    def _vulnerability_from_dict(self, data: dict[str, Any]) -> OSVVulnerability:
        """Create vulnerability from dictionary.

        Args:
            data: Dictionary containing vulnerability data.

        Returns:
            OSVVulnerability instance.
        """
        severity = [
            Severity(type=s["type"], score=s["score"])
            for s in data.get("severity", [])
        ]

        return OSVVulnerability(
            id=data.get("id", ""),
            summary=data.get("summary"),
            details=data.get("details"),
            modified=data.get("modified"),
            published=data.get("published"),
            aliases=data.get("aliases", []),
            related=data.get("related", []),
            affected=data.get("affected", []),
            severity=severity,
            references=data.get("references", []),
            schema_version=data.get("schema_version", "1.4.0"),
        )

    def store(self, purl: str, vulnerabilities: list[OSVVulnerability]) -> None:
        """Store vulnerability data for a package.

        Args:
            purl: Package URL.
            vulnerabilities: List of vulnerabilities to store.
        """
        cursor = self.conn.cursor()
        now = datetime.now(timezone.utc).isoformat()

        ecosystem, name, version = self._parse_purl(purl)

        try:
            # Insert or update package
            cursor.execute(
                """
                INSERT INTO packages (purl, name, version, ecosystem, queried_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(purl) DO UPDATE SET
                    queried_at = excluded.queried_at
                """,
                (purl, name, version, ecosystem, now),
            )

            # Get package ID
            cursor.execute("SELECT id FROM packages WHERE purl = ?", (purl,))
            package_id = cursor.fetchone()[0]

            # Clear existing vulnerability associations
            cursor.execute(
                "DELETE FROM package_vulnerabilities WHERE package_id = ?",
                (package_id,),
            )

            # Store vulnerabilities
            for vuln in vulnerabilities:
                vuln_data = json.dumps(self._vulnerability_to_dict(vuln))

                cursor.execute(
                    """
                    INSERT INTO vulnerabilities (vuln_id, data)
                    VALUES (?, ?)
                    ON CONFLICT(vuln_id) DO UPDATE SET
                        data = excluded.data
                    """,
                    (vuln.id, vuln_data),
                )

                # Get vulnerability ID
                cursor.execute(
                    "SELECT id FROM vulnerabilities WHERE vuln_id = ?",
                    (vuln.id,),
                )
                vulnerability_id = cursor.fetchone()[0]

                # Create association
                cursor.execute(
                    """
                    INSERT OR IGNORE INTO package_vulnerabilities
                    (package_id, vulnerability_id) VALUES (?, ?)
                    """,
                    (package_id, vulnerability_id),
                )

            self.conn.commit()
            logger.debug(f"Stored {len(vulnerabilities)} vulnerabilities for {purl}")

        except sqlite3.Error as e:
            self.conn.rollback()
            logger.error(f"Failed to store cache data for {purl}: {e}")
            raise

    def get(self, purl: str) -> list[OSVVulnerability] | None:
        """Get cached vulnerabilities for a package.

        Args:
            purl: Package URL.

        Returns:
            List of vulnerabilities if cached and not expired, None if expired,
            or empty list if no vulnerabilities were found for this package.
        """
        result = self.lookup(purl)

        if not result.cache_hit:
            return []

        if result.is_expired:
            return None

        return result.vulnerabilities

    def lookup(self, purl: str, ttl_hours: int | None = None) -> CacheLookupResult:
        """Look up cached vulnerabilities with detailed result.

        Args:
            purl: Package URL.
            ttl_hours: Optional TTL override in hours.

        Returns:
            CacheLookupResult with vulnerabilities, cache hit status, and expiration.
        """
        cursor = self.conn.cursor()
        ttl = ttl_hours if ttl_hours is not None else self.default_ttl_hours

        try:
            # Get package record
            cursor.execute(
                """
                SELECT id, queried_at FROM packages WHERE purl = ?
                """,
                (purl,),
            )
            row = cursor.fetchone()

            if not row:
                return CacheLookupResult(
                    vulnerabilities=[],
                    cache_hit=False,
                    is_expired=False,
                )

            package_id = row["id"]
            queried_at = datetime.fromisoformat(row["queried_at"])

            # Check if expired
            now = datetime.now(timezone.utc)
            expiration_time = queried_at + timedelta(hours=ttl)
            is_expired = now > expiration_time

            # Get vulnerabilities
            cursor.execute(
                """
                SELECT v.data
                FROM vulnerabilities v
                JOIN package_vulnerabilities pv ON v.id = pv.vulnerability_id
                WHERE pv.package_id = ?
                """,
                (package_id,),
            )

            vulnerabilities = []
            for row in cursor.fetchall():
                vuln_data = json.loads(row["data"])
                vulnerabilities.append(self._vulnerability_from_dict(vuln_data))

            return CacheLookupResult(
                vulnerabilities=vulnerabilities,
                cache_hit=True,
                is_expired=is_expired,
            )

        except sqlite3.Error as e:
            logger.error(f"Failed to lookup cache for {purl}: {e}")
            return CacheLookupResult(
                vulnerabilities=[],
                cache_hit=False,
                is_expired=False,
            )

    def clear(self) -> None:
        """Clear all cache entries."""
        cursor = self.conn.cursor()

        try:
            cursor.execute("DELETE FROM package_vulnerabilities")
            cursor.execute("DELETE FROM packages")
            cursor.execute("DELETE FROM vulnerabilities")
            self.conn.commit()
            logger.info("Cache cleared successfully")

        except sqlite3.Error as e:
            self.conn.rollback()
            logger.error(f"Failed to clear cache: {e}")
            raise

    def get_stats(self) -> CacheStats:
        """Get cache statistics.

        Returns:
            CacheStats with current cache metrics.
        """
        cursor = self.conn.cursor()

        try:
            # Count packages
            cursor.execute("SELECT COUNT(*) FROM packages")
            package_count = cursor.fetchone()[0]

            # Count vulnerabilities
            cursor.execute("SELECT COUNT(*) FROM vulnerabilities")
            vulnerability_count = cursor.fetchone()[0]

            # Get database file size
            db_size = self.db_path.stat().st_size if self.db_path.exists() else 0

            # Get oldest and newest entries
            cursor.execute(
                "SELECT MIN(queried_at), MAX(queried_at) FROM packages"
            )
            row = cursor.fetchone()

            oldest_entry = None
            newest_entry = None

            if row and row[0]:
                oldest_entry = datetime.fromisoformat(row[0])
            if row and row[1]:
                newest_entry = datetime.fromisoformat(row[1])

            return CacheStats(
                package_count=package_count,
                vulnerability_count=vulnerability_count,
                database_size_bytes=db_size,
                database_path=str(self.db_path),
                oldest_entry=oldest_entry,
                newest_entry=newest_entry,
            )

        except sqlite3.Error as e:
            logger.error(f"Failed to get cache stats: {e}")
            return CacheStats(
                package_count=0,
                vulnerability_count=0,
                database_size_bytes=0,
                database_path=str(self.db_path),
                oldest_entry=None,
                newest_entry=None,
            )

    def close(self) -> None:
        """Close the database connection."""
        if self.conn:
            self.conn.close()
            self.conn = None

    def __enter__(self) -> "VulnerabilityCache":
        """Context manager entry."""
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Context manager exit."""
        self.close()
