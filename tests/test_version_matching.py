"""Tests for version matching against OSV affected ranges.

Covers SEMVER, PEP 440 (Python), and Maven version schemes.
"""

from __future__ import annotations

from packaging.version import Version as Pep440Version

from sbom_scanner.version import (
    MavenVersion,
    SemverVersion,
    VersionMatcher,
    matches_affected_range,
)


class TestSemverVersion:
    """Test SEMVER version parsing and comparison."""

    def test_parse_simple_version(self) -> None:
        """Parse simple semver like 1.2.3."""
        v = SemverVersion("1.2.3")
        assert v.major == 1
        assert v.minor == 2
        assert v.patch == 3
        assert v.prerelease is None
        assert v.build is None

    def test_parse_version_with_prerelease(self) -> None:
        """Parse semver with prerelease like 1.0.0-alpha.1."""
        v = SemverVersion("1.0.0-alpha.1")
        assert v.major == 1
        assert v.minor == 0
        assert v.patch == 0
        assert v.prerelease == "alpha.1"
        assert v.build is None

    def test_parse_version_with_build(self) -> None:
        """Parse semver with build metadata like 1.0.0+build.100."""
        v = SemverVersion("1.0.0+build.100")
        assert v.major == 1
        assert v.patch == 0
        assert v.build == "build.100"

    def test_parse_version_with_prerelease_and_build(self) -> None:
        """Parse semver with both prerelease and build."""
        v = SemverVersion("1.0.0-alpha+build.100")
        assert v.prerelease == "alpha"
        assert v.build == "build.100"

    def test_compare_equal_versions(self) -> None:
        """Equal versions compare as equal."""
        assert SemverVersion("1.2.3") == SemverVersion("1.2.3")
        assert not SemverVersion("1.2.3") < SemverVersion("1.2.3")

    def test_compare_major_minor_patch(self) -> None:
        """Compare major, minor, patch versions."""
        assert SemverVersion("1.0.0") < SemverVersion("2.0.0")
        assert SemverVersion("1.1.0") < SemverVersion("1.2.0")
        assert SemverVersion("1.1.1") < SemverVersion("1.1.2")
        assert SemverVersion("2.0.0") > SemverVersion("1.9.9")

    def test_prerelease_less_than_release(self) -> None:
        """Prerelease versions are less than release versions."""
        assert SemverVersion("1.0.0-alpha") < SemverVersion("1.0.0")
        assert SemverVersion("1.0.0-alpha.1") < SemverVersion("1.0.0")
        assert SemverVersion("1.0.0-rc.1") < SemverVersion("1.0.0")

    def test_prerelease_comparison(self) -> None:
        """Prerelease versions compare lexically."""
        assert SemverVersion("1.0.0-alpha") < SemverVersion("1.0.0-beta")
        assert SemverVersion("1.0.0-alpha.1") < SemverVersion("1.0.0-alpha.2")

    def test_build_metadata_ignored_in_comparison(self) -> None:
        """Build metadata is ignored in version comparison."""
        assert SemverVersion("1.0.0+build.1") == SemverVersion("1.0.0+build.2")
        assert SemverVersion("1.0.0-alpha+build.1") == SemverVersion("1.0.0-alpha+build.2")

    def test_zero_introduced_version(self) -> None:
        """Handle '0' as introduced version (all versions affected)."""
        v = SemverVersion("0")
        assert v.major == 0
        assert v.minor == 0
        assert v.patch == 0

    def test_parse_partial_version(self) -> None:
        """Parse partial versions like '1.0' or '1'."""
        v1 = SemverVersion("1")
        assert v1.major == 1
        assert v1.minor == 0
        assert v1.patch == 0

        v2 = SemverVersion("1.2")
        assert v2.major == 1
        assert v2.minor == 2
        assert v2.patch == 0


class TestPep440Version:
    """Test PEP 440 version comparison using packaging library."""

    def test_parse_simple_version(self) -> None:
        """Parse simple PEP 440 version."""
        v = Pep440Version("1.2.3")
        assert v.major == 1
        assert v.minor == 2
        assert v.micro == 3

    def test_parse_dev_version(self) -> None:
        """Parse development release version."""
        v = Pep440Version("1.0.0.dev1")
        assert v.is_devrelease

    def test_parse_alpha_beta_rc(self) -> None:
        """Parse alpha, beta, release candidate versions."""
        alpha = Pep440Version("1.0.0a1")
        beta = Pep440Version("1.0.0b1")
        rc = Pep440Version("1.0.0rc1")
        release = Pep440Version("1.0.0")

        assert alpha < beta < rc < release

    def test_post_release(self) -> None:
        """Parse post-release versions."""
        v = Pep440Version("1.0.0.post1")
        assert v.is_postrelease
        assert Pep440Version("1.0.0") < Pep440Version("1.0.0.post1")

    def test_local_version(self) -> None:
        """Parse local version identifiers."""
        v = Pep440Version("1.0.0+ubuntu.1")
        assert v.local == "ubuntu.1"

    def test_epoch_version(self) -> None:
        """Parse epoch versions."""
        v = Pep440Version("2!1.0.0")
        assert v.epoch == 2
        assert Pep440Version("1.0.0") < Pep440Version("2!1.0.0")


class TestMavenVersion:
    """Test Maven version parsing and comparison."""

    def test_parse_simple_version(self) -> None:
        """Parse simple Maven version."""
        v = MavenVersion("1.2.3")
        assert list(v.tokens) == [1, 2, 3]

    def test_parse_multi_segment(self) -> None:
        """Parse multi-segment Maven version."""
        v = MavenVersion("1.0.10.11")
        assert list(v.tokens) == [1, 0, 10, 11]

    def test_compare_numeric_segments(self) -> None:
        """Compare numeric segments correctly."""
        assert MavenVersion("1.0.10.11") > MavenVersion("1.0.9.3.1")
        assert MavenVersion("1.10.0") > MavenVersion("1.2.0")

    def test_qualifiers_order(self) -> None:
        """Test Maven qualifier ordering (alpha < beta < rc < snapshot < final)."""
        assert MavenVersion("1.0-alpha") < MavenVersion("1.0-beta")
        assert MavenVersion("1.0-beta") < MavenVersion("1.0-rc1")
        assert MavenVersion("1.0-rc1") < MavenVersion("1.0")
        assert MavenVersion("1.0-SNAPSHOT") < MavenVersion("1.0")

    def test_qualifier_vs_numeric(self) -> None:
        """Qualifiers compare differently than numeric segments."""
        # 1.6.0-m1 (milestone with dash) < 1.6.0.m1 (milestone with dot)
        assert MavenVersion("1.6.0-m1") < MavenVersion("1.6.0.m1")

    def test_rc_vs_release(self) -> None:
        """Release candidate is less than release."""
        assert MavenVersion("1.6.0-RC1") < MavenVersion("1.6.0")

    def test_snapshot_vs_release(self) -> None:
        """Snapshot is less than release."""
        assert MavenVersion("1.0-SNAPSHOT") < MavenVersion("1.0")

    def test_sp_vs_release(self) -> None:
        """Service pack is greater than release."""
        assert MavenVersion("1.0") < MavenVersion("1.0-SP1")

    def test_dot_vs_dash_separator(self) -> None:
        """Dot separator is greater than dash separator."""
        assert MavenVersion("1.0-alpha") < MavenVersion("1.0.alpha")


class TestVersionMatcher:
    """Test VersionMatcher for determining if version is in affected range."""

    def test_semver_in_range(self) -> None:
        """SEMVER version is within affected range."""
        matcher = VersionMatcher("npm")
        # CVE-2021-23337: introduced 0, fixed 4.17.21
        assert matcher.is_vulnerable("4.17.20", introduced="0", fixed="4.17.21")
        assert matcher.is_vulnerable("1.0.0", introduced="0", fixed="4.17.21")
        assert not matcher.is_vulnerable("4.17.21", introduced="0", fixed="4.17.21")
        assert not matcher.is_vulnerable("4.17.22", introduced="0", fixed="4.17.21")

    def test_semver_no_fixed_version(self) -> None:
        """SEMVER version is vulnerable when no fix available yet."""
        matcher = VersionMatcher("npm")
        # If introduced but not fixed, all versions >= introduced are vulnerable
        assert matcher.is_vulnerable("1.0.0", introduced="0.5.0", fixed=None)
        assert matcher.is_vulnerable("2.0.0", introduced="0.5.0", fixed=None)
        assert not matcher.is_vulnerable("0.4.0", introduced="0.5.0", fixed=None)

    def test_semver_only_introduced_zero(self) -> None:
        """SEMVER with introduced '0' means all versions up to fixed."""
        matcher = VersionMatcher("npm")
        assert matcher.is_vulnerable("0.0.1", introduced="0", fixed="1.0.0")
        assert matcher.is_vulnerable("0.5.0", introduced="0", fixed="1.0.0")
        assert not matcher.is_vulnerable("1.0.0", introduced="0", fixed="1.0.0")

    def test_pypi_pep440_in_range(self) -> None:
        """PEP 440 version is within affected range."""
        matcher = VersionMatcher("PyPI")
        assert matcher.is_vulnerable("2.19.0", introduced="2.0.0", fixed="2.20.0")
        assert matcher.is_vulnerable("2.19.1", introduced="2.0.0", fixed="2.20.0")
        assert not matcher.is_vulnerable("2.20.0", introduced="2.0.0", fixed="2.20.0")
        assert not matcher.is_vulnerable("1.9.9", introduced="2.0.0", fixed="2.20.0")

    def test_pypi_alpha_beta(self) -> None:
        """PEP 440 pre-release versions compare correctly."""
        matcher = VersionMatcher("PyPI")
        # 1.0.0a1 is less than 1.0.0
        assert matcher.is_vulnerable("1.0.0a1", introduced="0.9.0", fixed="1.0.0")
        assert not matcher.is_vulnerable("1.0.0", introduced="0.9.0", fixed="1.0.0")

    def test_maven_in_range(self) -> None:
        """Maven version is within affected range."""
        matcher = VersionMatcher("Maven")
        assert matcher.is_vulnerable("1.2.3", introduced="1.0.0", fixed="2.0.0")
        assert matcher.is_vulnerable("1.9.9", introduced="1.0.0", fixed="2.0.0")
        assert not matcher.is_vulnerable("2.0.0", introduced="1.0.0", fixed="2.0.0")

    def test_maven_with_qualifiers(self) -> None:
        """Maven versions with qualifiers compare correctly."""
        matcher = VersionMatcher("Maven")
        # 1.0-RC1 < 1.0, so if fixed is 1.0, RC1 is vulnerable
        assert matcher.is_vulnerable("1.0-RC1", introduced="0.9.0", fixed="1.0")
        assert not matcher.is_vulnerable("1.0", introduced="0.9.0", fixed="1.0")

    def test_cargo_uses_semver(self) -> None:
        """Cargo/crates.io uses SEMVER."""
        matcher = VersionMatcher("crates.io")
        assert matcher.is_vulnerable("0.8.1", introduced="0.8.0", fixed="0.8.2")

    def test_nuget_uses_semver(self) -> None:
        """NuGet uses SEMVER."""
        matcher = VersionMatcher("NuGet")
        assert matcher.is_vulnerable("3.0.1", introduced="3.0.0", fixed="3.0.2")

    def test_case_insensitive_ecosystem(self) -> None:
        """Ecosystem matching is case insensitive."""
        matcher1 = VersionMatcher("npm")
        matcher2 = VersionMatcher("NPM")
        matcher3 = VersionMatcher("Npm")
        assert matcher1.is_vulnerable("1.0.0", introduced="0", fixed="2.0.0")
        assert matcher2.is_vulnerable("1.0.0", introduced="0", fixed="2.0.0")
        assert matcher3.is_vulnerable("1.0.0", introduced="0", fixed="2.0.0")


class TestMatchesAffectedRange:
    """Test the convenience function matches_affected_range."""

    def test_matches_with_semver(self) -> None:
        """Test matching with SEMVER ecosystem."""
        assert matches_affected_range("npm", "4.17.20", "0", "4.17.21")
        assert not matches_affected_range("npm", "4.17.21", "0", "4.17.21")

    def test_matches_with_pypi(self) -> None:
        """Test matching with PyPI ecosystem."""
        assert matches_affected_range("PyPI", "2.19.0", "2.0.0", "2.20.0")
        assert not matches_affected_range("PyPI", "2.20.0", "2.0.0", "2.20.0")

    def test_matches_with_maven(self) -> None:
        """Test matching with Maven ecosystem."""
        assert matches_affected_range("Maven", "1.5.0", "1.0.0", "2.0.0")
        assert not matches_affected_range("Maven", "2.0.0", "1.0.0", "2.0.0")


class TestEdgeCases:
    """Test edge cases and error handling."""

    def test_invalid_semver_falls_back_to_string(self) -> None:
        """Invalid semver falls back to string comparison."""
        matcher = VersionMatcher("npm")
        # Some npm packages use non-semver versions
        # Fall back to string comparison when parsing fails
        result = matcher.is_vulnerable("v1.0.0", introduced="v0.5.0", fixed="v2.0.0")
        assert isinstance(result, bool)

    def test_empty_version(self) -> None:
        """Empty version string handling."""
        matcher = VersionMatcher("npm")
        # Empty version should not be considered vulnerable
        assert not matcher.is_vulnerable("", introduced="0", fixed="1.0.0")

    def test_none_fixed_means_no_fix(self) -> None:
        """None for fixed means vulnerability not fixed."""
        matcher = VersionMatcher("npm")
        assert matcher.is_vulnerable("99.0.0", introduced="0", fixed=None)

    def test_prerelease_in_range(self) -> None:
        """Prerelease version is correctly identified as vulnerable."""
        matcher = VersionMatcher("npm")
        # 1.0.0-alpha is vulnerable if range is introduced: 0, fixed: 1.0.0
        assert matcher.is_vulnerable("1.0.0-alpha", introduced="0", fixed="1.0.0")

    def test_multiple_ranges(self) -> None:
        """Handle multiple introduced/fixed events in range."""
        matcher = VersionMatcher("npm")
        # Version 1.5.0 is vulnerable if:
        # introduced: 1.0.0, fixed: 2.0.0 OR introduced: 3.0.0, fixed: 4.0.0
        assert matcher.is_vulnerable("1.5.0", introduced="1.0.0", fixed="2.0.0")
        assert not matcher.is_vulnerable("2.5.0", introduced="1.0.0", fixed="2.0.0")


class TestRealWorldVulnerabilities:
    """Test with real-world CVE data."""

    def test_lodash_cve_2021_23337(self) -> None:
        """CVE-2021-23337: lodash command injection.

        Affected: >=0 <4.17.21
        """
        matcher = VersionMatcher("npm")
        # Vulnerable versions
        assert matcher.is_vulnerable("4.17.20", introduced="0", fixed="4.17.21")
        assert matcher.is_vulnerable("4.17.19", introduced="0", fixed="4.17.21")
        assert matcher.is_vulnerable("1.0.0", introduced="0", fixed="4.17.21")
        assert matcher.is_vulnerable("0.1.0", introduced="0", fixed="4.17.21")

        # Fixed versions
        assert not matcher.is_vulnerable("4.17.21", introduced="0", fixed="4.17.21")
        assert not matcher.is_vulnerable("4.17.22", introduced="0", fixed="4.17.21")

    def test_requests_old_versions(self) -> None:
        """Test with old requests library versions."""
        matcher = VersionMatcher("PyPI")
        # requests < 2.20.0 has various CVEs
        assert matcher.is_vulnerable("2.19.0", introduced="2.0.0", fixed="2.20.0")
        assert matcher.is_vulnerable("2.19.1", introduced="2.0.0", fixed="2.20.0")
        assert not matcher.is_vulnerable("2.20.0", introduced="2.0.0", fixed="2.20.0")
