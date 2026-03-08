"""Tests for CLI argument parsing and validation."""

import subprocess
import sys
from pathlib import Path


class TestCLIHelp:
    """Tests for --help flag."""

    def test_help_displays_all_flags(self):
        """Running 'sbom-scanner --help' displays all flags and usage examples."""
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner", "--help"],
            capture_output=True,
            text=True,
            cwd=str(Path(__file__).parent.parent),
        )
        assert result.returncode == 0
        assert "usage:" in result.stdout.lower()
        assert "--help" in result.stdout
        assert "--version" in result.stdout
        assert "--path" in result.stdout
        assert "--output" in result.stdout

    def test_help_includes_description(self):
        """Help text includes tool description."""
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner", "--help"],
            capture_output=True,
            text=True,
            cwd=str(Path(__file__).parent.parent),
        )
        assert result.returncode == 0
        assert "sbom" in result.stdout.lower() or "scan" in result.stdout.lower()


class TestCLIVersion:
    """Tests for --version flag."""

    def test_version_displays_version_number(self):
        """Running 'sbom-scanner --version' displays version number."""
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner", "--version"],
            capture_output=True,
            text=True,
            cwd=str(Path(__file__).parent.parent),
        )
        assert result.returncode == 0
        # Should contain version in format X.Y.Z
        assert "0.1.0" in result.stdout or "0.1.0" in result.stderr

    def test_version_exits_immediately(self):
        """Version flag exits immediately without scanning."""
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner", "--version"],
            capture_output=True,
            text=True,
            cwd=str(Path(__file__).parent.parent),
        )
        assert result.returncode == 0
        # Should be a quick exit - output should only contain version info
        # (not "scanning" or "lockfile" messages)
        assert "lockfile" not in result.stdout.lower()
        assert "scanning" not in result.stdout.lower()


class TestCLIPath:
    """Tests for --path flag."""

    def test_path_validates_directory_exists(self, tmp_path: Path):
        """Running 'sbom-scanner --path /nonexistent' exits with code 2 and error message."""
        nonexistent_path = tmp_path / "does_not_exist"
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner", "--path", str(nonexistent_path)],
            capture_output=True,
            text=True,
            cwd=str(Path(__file__).parent.parent),
        )
        assert result.returncode == 2
        # Error message should mention the path
        output = result.stdout + result.stderr
        assert "not found" in output.lower() or "does not exist" in output.lower()

    def test_path_accepts_valid_directory(self, tmp_path: Path):
        """Running 'sbom-scanner --path <valid_dir>' succeeds."""
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner", "--path", str(tmp_path)],
            capture_output=True,
            text=True,
            cwd=str(Path(__file__).parent.parent),
        )
        # Should not fail due to invalid path
        assert "not found" not in (result.stdout + result.stderr).lower()


class TestCLINoLockfiles:
    """Tests for running scanner with no lockfiles."""

    def test_empty_directory_outputs_no_lockfiles(self, tmp_path: Path):
        """Running 'sbom-scanner' in empty directory outputs 'No lockfiles found'."""
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner"],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
        )
        # Should exit cleanly with message about no lockfiles
        assert result.returncode == 0
        output = result.stdout + result.stderr
        assert "no lockfiles" in output.lower() or "lockfile" in output.lower()


class TestCLIShortFlags:
    """Tests for short flag alternatives."""

    def test_help_short_flag(self):
        """-h displays help same as --help."""
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner", "-h"],
            capture_output=True,
            text=True,
            cwd=str(Path(__file__).parent.parent),
        )
        assert result.returncode == 0
        assert "--help" in result.stdout

    def test_output_short_flag(self, tmp_path: Path):
        """-o is accepted as short form of --output."""
        output_file = tmp_path / "output.json"
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner", "-o", str(output_file)],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
        )
        # Should not error due to unknown argument
        assert "unrecognized" not in (result.stdout + result.stderr).lower()


class TestCLIOutput:
    """Tests for --output flag."""

    def test_output_flag_accepts_path(self, tmp_path: Path):
        """--output accepts a file path argument."""
        output_file = tmp_path / "sbom.json"
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "sbom_scanner",
                "--output",
                str(output_file),
            ],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
        )
        # Should not error due to missing argument
        assert "required" not in (result.stdout + result.stderr).lower() or "argument" not in (
            result.stdout + result.stderr
        ).lower()


class TestCLICacheStats:
    """Tests for --cache-stats flag."""

    def test_cache_stats_shows_statistics(self, tmp_path):
        """Running 'sbom-scanner --cache-stats' displays cache statistics."""
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner", "--cache-stats"],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
        )
        assert result.returncode == 0
        assert "cache" in result.stdout.lower()
        assert "packages cached" in result.stdout.lower()

    def test_cache_stats_exits_immediately(self, tmp_path):
        """--cache-stats exits immediately without scanning."""
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner", "--cache-stats"],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
        )
        # Should not show "No lockfiles found" or scan-related messages
        assert result.returncode == 0
        assert "lockfiles" not in result.stdout.lower()


class TestCLIClearCache:
    """Tests for --clear-cache flag."""

    def test_clear_cache_shows_success_message(self, tmp_path):
        """Running 'sbom-scanner --clear-cache' shows success message."""
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner", "--clear-cache"],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
        )
        assert result.returncode == 0
        assert "cleared" in result.stdout.lower()

    def test_clear_cache_exits_immediately(self, tmp_path):
        """--clear-cache exits immediately without scanning."""
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner", "--clear-cache"],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
        )
        # Should not show "No lockfiles found" or scan-related messages
        assert result.returncode == 0
        assert "lockfiles" not in result.stdout.lower()


class TestCLIMinSeverity:
    """Tests for --min-severity flag."""

    def test_min_severity_accepted_in_help(self):
        """--min-severity flag is documented in help output."""
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner", "--help"],
            capture_output=True,
            text=True,
            cwd=str(Path(__file__).parent.parent),
        )
        assert result.returncode == 0
        assert "--min-severity" in result.stdout

    def test_min_severity_accepts_valid_values(self, tmp_path: Path):
        """--min-severity accepts valid severity levels (critical, high, medium, low, none)."""
        for level in ["critical", "high", "medium", "low", "none"]:
            result = subprocess.run(
                [sys.executable, "-m", "sbom_scanner", "--min-severity", level],
                capture_output=True,
                text=True,
                cwd=str(tmp_path),
            )
            # Should not error due to invalid choice
            assert "invalid choice" not in (result.stdout + result.stderr).lower()

    def test_min_severity_rejects_invalid_values(self, tmp_path: Path):
        """--min-severity rejects invalid severity levels."""
        result = subprocess.run(
            [sys.executable, "-m", "sbom_scanner", "--min-severity", "invalid"],
            capture_output=True,
            text=True,
            cwd=str(tmp_path),
        )
        assert result.returncode == 2
        assert "invalid choice" in (result.stdout + result.stderr).lower()
