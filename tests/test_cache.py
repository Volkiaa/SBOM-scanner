"""Tests for SQLite vulnerability cache."""

from __future__ import annotations

import os
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from sbom_scanner.osv.cache import (
    CacheStats,
    VulnerabilityCache,
)
from sbom_scanner.osv.models import (
    OSVVulnerability,
    Severity,
)


class TestCacheInitialization:
    """Test cache database initialization."""

    def test_creates_database_file(self) -> None:
        """Cache creates database file on initialization."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))
            assert db_path.exists()
            cache.close()

    def test_creates_required_tables(self) -> None:
        """Cache creates all required tables."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            # Verify tables exist
            cursor = cache.conn.cursor()
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = {row[0] for row in cursor.fetchall()}

            assert "packages" in tables
            assert "vulnerabilities" in tables
            assert "package_vulnerabilities" in tables
            assert "query_metadata" in tables
            cache.close()

    def test_creates_indexes(self) -> None:
        """Cache creates indexes for performance."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            cursor = cache.conn.cursor()
            cursor.execute("SELECT name FROM sqlite_master WHERE type='index'")
            indexes = {row[0] for row in cursor.fetchall()}

            assert "idx_packages_lookup" in indexes
            assert "idx_vuln_id" in indexes
            cache.close()

    def test_default_cache_path(self) -> None:
        """Cache uses default path in ~/.sbom/."""
        expected_path = Path.home() / ".sbom" / "vulnerability_cache.db"
        cache = VulnerabilityCache()
        assert cache.db_path == expected_path
        cache.close()

    def test_creates_parent_directory(self) -> None:
        """Cache creates parent directory if it doesn't exist."""
        with tempfile.TemporaryDirectory() as tmpdir:
            parent_dir = Path(tmpdir) / "nested" / "deep"
            db_path = parent_dir / "cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))
            assert parent_dir.exists()
            cache.close()


class TestCacheCorruptionHandling:
    """Test handling of corrupted database."""

    def test_recreate_corrupted_database(self) -> None:
        """Cache recreates corrupted database."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "corrupted.db"
            # Create a corrupted file
            db_path.write_text("not a valid sqlite database")

            # Should recreate without error
            cache = VulnerabilityCache(db_path=str(db_path))
            assert db_path.exists()
            # Should be valid now
            cursor = cache.conn.cursor()
            cursor.execute("SELECT 1")
            cache.close()

    def test_recreate_on_invalid_schema(self) -> None:
        """Cache recreates database with invalid schema."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "invalid.db"
            # Create valid sqlite but wrong schema
            conn = sqlite3.connect(str(db_path))
            conn.execute("CREATE TABLE wrong_table (id INTEGER)")
            conn.close()

            # Should recreate with correct schema
            cache = VulnerabilityCache(db_path=str(db_path))
            cursor = cache.conn.cursor()
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = {row[0] for row in cursor.fetchall()}
            assert "packages" in tables
            cache.close()


class TestCacheStoreAndRetrieve:
    """Test storing and retrieving vulnerability data."""

    def test_store_single_vulnerability(self) -> None:
        """Cache can store a single vulnerability."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            vuln = OSVVulnerability(
                id="GHSA-1234",
                summary="Test vulnerability",
                severity=[Severity(type="CVSS_V3", score="7.5")],
            )
            cache.store("pkg:npm/lodash@4.17.20", [vuln])

            # Verify stored
            cursor = cache.conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM vulnerabilities")
            assert cursor.fetchone()[0] == 1
            cache.close()

    def test_store_multiple_vulnerabilities(self) -> None:
        """Cache can store multiple vulnerabilities for a package."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            vulns = [
                OSVVulnerability(id="GHSA-1111", summary="First vuln"),
                OSVVulnerability(id="GHSA-2222", summary="Second vuln"),
            ]
            cache.store("pkg:npm/lodash@4.17.20", vulns)

            cursor = cache.conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM vulnerabilities")
            assert cursor.fetchone()[0] == 2
            cache.close()

    def test_retrieve_cached_vulnerabilities(self) -> None:
        """Cache can retrieve stored vulnerabilities."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            vuln = OSVVulnerability(
                id="GHSA-1234",
                summary="Test vulnerability",
                severity=[Severity(type="CVSS_V3", score="7.5")],
                aliases=["CVE-2023-1234"],
            )
            cache.store("pkg:npm/lodash@4.17.20", [vuln])

            retrieved = cache.get("pkg:npm/lodash@4.17.20")

            assert len(retrieved) == 1
            assert retrieved[0].id == "GHSA-1234"
            assert retrieved[0].summary == "Test vulnerability"
            cache.close()

    def test_retrieve_returns_empty_for_unknown_package(self) -> None:
        """Cache returns empty list for unknown package."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            retrieved = cache.get("pkg:npm/unknown@1.0.0")
            assert retrieved == []
            cache.close()

    def test_store_and_retrieve_multiple_packages(self) -> None:
        """Cache handles multiple packages independently."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            cache.store("pkg:npm/lodash@4.17.20", [
                OSVVulnerability(id="GHSA-1111", summary="Lodash vuln")
            ])
            cache.store("pkg:npm/express@4.18.0", [
                OSVVulnerability(id="GHSA-2222", summary="Express vuln")
            ])

            lodash_vulns = cache.get("pkg:npm/lodash@4.17.20")
            express_vulns = cache.get("pkg:npm/express@4.18.0")

            assert len(lodash_vulns) == 1
            assert lodash_vulns[0].id == "GHSA-1111"
            assert len(express_vulns) == 1
            assert express_vulns[0].id == "GHSA-2222"
            cache.close()


class TestCacheExpiration:
    """Test cache entry expiration (TTL)."""

    def test_cache_hit_within_ttl(self) -> None:
        """Cache returns data within TTL."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path), default_ttl_hours=24)

            vuln = OSVVulnerability(id="GHSA-1234", summary="Test")
            cache.store("pkg:npm/lodash@4.17.20", [vuln])

            # Should be a hit (just stored)
            retrieved = cache.get("pkg:npm/lodash@4.17.20")
            assert len(retrieved) == 1
            cache.close()

    def test_cache_miss_after_ttl(self) -> None:
        """Cache returns None for expired entries."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path), default_ttl_hours=1)

            vuln = OSVVulnerability(id="GHSA-1234", summary="Test")
            cache.store("pkg:npm/lodash@4.17.20", [vuln])

            # Simulate expiration by moving timestamp back
            cursor = cache.conn.cursor()
            old_time = datetime.now(timezone.utc) - timedelta(hours=2)
            cursor.execute(
                "UPDATE packages SET queried_at = ? WHERE purl = ?",
                (old_time.isoformat(), "pkg:npm/lodash@4.17.20")
            )
            cache.conn.commit()

            # Should return None (expired)
            retrieved = cache.get("pkg:npm/lodash@4.17.20")
            assert retrieved is None
            cache.close()

    def test_default_ttl_is_24_hours(self) -> None:
        """Default TTL is 24 hours."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            assert cache.default_ttl_hours == 24
            cache.close()

    def test_custom_ttl(self) -> None:
        """Cache supports custom TTL."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path), default_ttl_hours=48)

            assert cache.default_ttl_hours == 48
            cache.close()


class TestCacheLookupMethod:
    """Test cache lookup with expiration check."""

    def test_lookup_returns_vulns_and_cache_hit(self) -> None:
        """Lookup returns vulnerabilities and cache hit status."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            vuln = OSVVulnerability(id="GHSA-1234", summary="Test")
            cache.store("pkg:npm/lodash@4.17.20", [vuln])

            result = cache.lookup("pkg:npm/lodash@4.17.20")

            assert result.cache_hit is True
            assert result.is_expired is False
            assert len(result.vulnerabilities) == 1
            cache.close()

    def test_lookup_returns_cache_miss_for_unknown(self) -> None:
        """Lookup returns cache miss for unknown package."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            result = cache.lookup("pkg:npm/unknown@1.0.0")

            assert result.cache_hit is False
            assert result.is_expired is False
            assert result.vulnerabilities == []
            cache.close()

    def test_lookup_returns_expired_for_old_entry(self) -> None:
        """Lookup marks expired entries correctly."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path), default_ttl_hours=1)

            vuln = OSVVulnerability(id="GHSA-1234", summary="Test")
            cache.store("pkg:npm/lodash@4.17.20", [vuln])

            # Expire the entry
            cursor = cache.conn.cursor()
            old_time = datetime.now(timezone.utc) - timedelta(hours=2)
            cursor.execute(
                "UPDATE packages SET queried_at = ? WHERE purl = ?",
                (old_time.isoformat(), "pkg:npm/lodash@4.17.20")
            )
            cache.conn.commit()

            result = cache.lookup("pkg:npm/lodash@4.17.20")

            assert result.cache_hit is True
            assert result.is_expired is True
            cache.close()


class TestCacheClear:
    """Test clearing cache."""

    def test_clear_all_entries(self) -> None:
        """Clear removes all cache entries."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            cache.store("pkg:npm/lodash@4.17.20", [OSVVulnerability(id="GHSA-1111")])
            cache.store("pkg:npm/express@4.18.0", [OSVVulnerability(id="GHSA-2222")])

            cache.clear()

            # Verify all tables are empty
            cursor = cache.conn.cursor()
            for table in ["packages", "vulnerabilities", "package_vulnerabilities"]:
                cursor.execute(f"SELECT COUNT(*) FROM {table}")
                assert cursor.fetchone()[0] == 0
            cache.close()

    def test_clear_preserves_database(self) -> None:
        """Clear preserves database file and schema."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            cache.store("pkg:npm/lodash@4.17.20", [OSVVulnerability(id="GHSA-1111")])
            cache.clear()

            # Database should still exist with correct schema
            assert db_path.exists()
            cursor = cache.conn.cursor()
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = {row[0] for row in cursor.fetchall()}
            assert "packages" in tables
            cache.close()


class TestCacheStats:
    """Test cache statistics."""

    def test_stats_empty_cache(self) -> None:
        """Stats for empty cache shows zeros."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            stats = cache.get_stats()

            assert stats.package_count == 0
            assert stats.vulnerability_count == 0
            assert stats.database_size_bytes > 0  # Database file exists
            cache.close()

    def test_stats_with_entries(self) -> None:
        """Stats correctly counts cache entries."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            cache.store("pkg:npm/lodash@4.17.20", [
                OSVVulnerability(id="GHSA-1111"),
                OSVVulnerability(id="GHSA-2222"),
            ])
            cache.store("pkg:npm/express@4.18.0", [OSVVulnerability(id="GHSA-3333")])

            stats = cache.get_stats()

            assert stats.package_count == 2
            assert stats.vulnerability_count == 3
            cache.close()

    def test_stats_oldest_newest_entries(self) -> None:
        """Stats tracks oldest and newest entry timestamps."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            # Store first package
            cache.store("pkg:npm/lodash@4.17.20", [OSVVulnerability(id="GHSA-1111")])

            # Small delay
            import time
            time.sleep(0.01)

            # Store second package
            cache.store("pkg:npm/express@4.18.0", [OSVVulnerability(id="GHSA-2222")])

            stats = cache.get_stats()

            assert stats.oldest_entry is not None
            assert stats.newest_entry is not None
            assert stats.oldest_entry <= stats.newest_entry
            cache.close()

    def test_stats_database_path(self) -> None:
        """Stats includes database path."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            stats = cache.get_stats()

            assert stats.database_path == str(db_path)
            cache.close()


class TestCacheFormatVersion:
    """Test cache format versioning."""

    def test_stores_format_version(self) -> None:
        """Cache stores format version in metadata."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            cursor = cache.conn.cursor()
            cursor.execute("SELECT value FROM query_metadata WHERE key = 'format_version'")
            version = cursor.fetchone()

            assert version is not None
            assert version[0] == "1.0"
            cache.close()


class TestVulnerabilitySerialization:
    """Test serialization of vulnerability data."""

    def test_preserves_full_vulnerability_data(self) -> None:
        """Cache preserves all vulnerability fields."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            vuln = OSVVulnerability(
                id="GHSA-1234-5678",
                summary="Test vulnerability summary",
                details="Detailed description of the vulnerability",
                modified="2023-01-15T10:30:00Z",
                published="2023-01-10T00:00:00Z",
                aliases=["CVE-2023-1234", "PYSEC-2023-1"],
                related=["GHSA-9999"],
                affected=[{
                    "package": {"name": "test-pkg", "ecosystem": "npm"},
                    "ranges": [{
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]
                    }],
                    "database_specific": {"severity": "HIGH"}
                }],
                severity=[Severity(type="CVSS_V3", score="7.5")],
                references=[
                    {"type": "ADVISORY", "url": "https://example.com/advisory"},
                    {"type": "FIX", "url": "https://github.com/fix"}
                ],
                schema_version="1.4.0"
            )

            cache.store("pkg:npm/test-pkg@0.5.0", [vuln])
            retrieved = cache.get("pkg:npm/test-pkg@0.5.0")[0]

            assert retrieved.id == "GHSA-1234-5678"
            assert retrieved.summary == "Test vulnerability summary"
            assert retrieved.details == "Detailed description of the vulnerability"
            assert retrieved.modified == "2023-01-15T10:30:00Z"
            assert retrieved.published == "2023-01-10T00:00:00Z"
            assert retrieved.aliases == ["CVE-2023-1234", "PYSEC-2023-1"]
            assert retrieved.related == ["GHSA-9999"]
            assert len(retrieved.affected) == 1
            assert len(retrieved.severity) == 1
            assert len(retrieved.references) == 2
            assert retrieved.schema_version == "1.4.0"
            cache.close()

    def test_handles_empty_vulnerability_list(self) -> None:
        """Cache stores empty vulnerability list correctly."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"
            cache = VulnerabilityCache(db_path=str(db_path))

            cache.store("pkg:npm/clean-pkg@1.0.0", [])
            retrieved = cache.get("pkg:npm/clean-pkg@1.0.0")

            assert retrieved == []
            cache.close()


class TestCacheConcurrentAccess:
    """Test cache handles concurrent access safely."""

    def test_multiple_instances_same_database(self) -> None:
        """Multiple cache instances can access same database."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_cache.db"

            cache1 = VulnerabilityCache(db_path=str(db_path))
            cache1.store("pkg:npm/lodash@4.17.20", [OSVVulnerability(id="GHSA-1111")])
            cache1.close()

            cache2 = VulnerabilityCache(db_path=str(db_path))
            retrieved = cache2.get("pkg:npm/lodash@4.17.20")

            assert len(retrieved) == 1
            assert retrieved[0].id == "GHSA-1111"
            cache2.close()
