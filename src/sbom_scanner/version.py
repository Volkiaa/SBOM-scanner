"""Version matching for comparing package versions against OSV affected ranges.

Supports SEMVER (npm, Cargo, NuGet), PEP 440 (Python/PyPI), and Maven version schemes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from packaging.version import InvalidVersion
from packaging.version import Version as Pep440Version


def _try_parse_int(s: str) -> int | str:
    """Try to parse string as int, return as-is if not possible."""
    try:
        return int(s)
    except ValueError:
        return s


@dataclass(frozen=True, order=False)
class SemverVersion:
    """Semantic version parser and comparator.

    Supports standard semver format: MAJOR.MINOR.PATCH[-prerelease][+build]
    Handles partial versions like "1" or "1.0"
    """

    major: int = 0
    minor: int = 0
    patch: int = 0
    prerelease: str | None = None
    build: str | None = None

    def __init__(self, version_str: str) -> None:
        """Parse a semantic version string."""
        # Handle special case "0" meaning all versions
        if version_str == "0":
            object.__setattr__(self, "major", 0)
            object.__setattr__(self, "minor", 0)
            object.__setattr__(self, "patch", 0)
            object.__setattr__(self, "prerelease", None)
            object.__setattr__(self, "build", None)
            return

        # Parse main version parts
        # Pattern: major.minor.patch-prerelease+build or major.minor.patch+build-prerelease
        # Prerelease comes before build metadata per semver spec
        pattern = r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([a-zA-Z0-9.]+))?(?:\+([a-zA-Z0-9.]+))?$"

        # Also handle +build before -prerelease (non-standard but seen in practice)
        alt_pattern = r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\+([a-zA-Z0-9.]+))?(?:-([a-zA-Z0-9.]+))?$"

        match = re.match(pattern, version_str)
        groups_list: list[str | None]
        if not match:
            match = re.match(alt_pattern, version_str)
            if match:
                # Swap groups if alternative pattern matched
                groups_list = list(match.groups())
                # Swap prerelease and build
                groups_list[3], groups_list[4] = groups_list[4], groups_list[3]
            else:
                raise ValueError(f"Invalid semver: {version_str}")
        else:
            groups_list = list(match.groups())

        object.__setattr__(self, "major", int(groups_list[0]) if groups_list[0] else 0)
        object.__setattr__(self, "minor", int(groups_list[1]) if groups_list[1] else 0)
        object.__setattr__(self, "patch", int(groups_list[2]) if groups_list[2] else 0)
        object.__setattr__(self, "prerelease", groups_list[3])
        object.__setattr__(self, "build", groups_list[4])

    def __str__(self) -> str:
        """Convert back to string representation."""
        result = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            result += f"-{self.prerelease}"
        if self.build:
            result += f"+{self.build}"
        return result

    def __eq__(self, other: object) -> bool:
        """Compare two versions for equality (ignores build metadata)."""
        if not isinstance(other, SemverVersion):
            return NotImplemented
        return (
            self.major == other.major
            and self.minor == other.minor
            and self.patch == other.patch
            and self.prerelease == other.prerelease
        )

    def __lt__(self, other: SemverVersion) -> bool:
        """Compare two versions (less than)."""
        # Compare major, minor, patch
        if self.major != other.major:
            return self.major < other.major
        if self.minor != other.minor:
            return self.minor < other.minor
        if self.patch != other.patch:
            return self.patch < other.patch

        # Prerelease comparison: release > any prerelease
        if self.prerelease is None and other.prerelease is not None:
            return False  # release is greater
        if self.prerelease is not None and other.prerelease is None:
            return True  # prerelease is less than release

        # Both have prerelease or both don't - compare lexically
        if self.prerelease != other.prerelease:
            if self.prerelease is None or other.prerelease is None:
                return self.prerelease is not None
            return self._compare_prerelease(self.prerelease, other.prerelease) < 0

        return False

    def __le__(self, other: SemverVersion) -> bool:
        return self == other or self < other

    def __gt__(self, other: SemverVersion) -> bool:
        return not self <= other

    def __ge__(self, other: SemverVersion) -> bool:
        return not self < other

    @staticmethod
    def _compare_prerelease(a: str, b: str) -> int:
        """Compare two prerelease identifiers.

        Per semver spec, compare dot-separated identifiers numerically
        if both are numeric, otherwise lexically.
        """
        a_parts = a.split(".")
        b_parts = b.split(".")

        for i in range(min(len(a_parts), len(b_parts))):
            a_id = a_parts[i]
            b_id = b_parts[i]

            # Try numeric comparison first
            try:
                a_num = int(a_id)
                b_num = int(b_id)
                if a_num != b_num:
                    return -1 if a_num < b_num else 1
            except ValueError:
                # Lexical comparison
                if a_id != b_id:
                    return -1 if a_id < b_id else 1

        # Shorter prerelease is less than longer
        if len(a_parts) != len(b_parts):
            return -1 if len(a_parts) < len(b_parts) else 1

        return 0


@dataclass(frozen=True, order=False)
class MavenVersion:
    """Maven version parser and comparator.

    Implements Maven's ComparableVersion logic:
    - Numeric segments compared numerically
    - Known qualifiers: alpha=1, beta=2, milestone=3, rc=4, snapshot=5, final=6, sp=7
    - Unknown qualifiers compared lexically
    - Dash separator < dot separator
    """

    tokens: tuple = ()

    # Qualifier precedence (lower = older)
    _QUALIFIERS = {
        "alpha": 1,
        "a": 1,
        "beta": 2,
        "b": 2,
        "milestone": 3,
        "m": 3,
        "rc": 4,
        "cr": 4,
        "snapshot": 5,
        "final": 6,
        "ga": 6,
        "release": 6,
        "sp": 7,
    }

    def __init__(self, version_str: str) -> None:
        """Parse a Maven version string into tokens."""
        object.__setattr__(self, "tokens", tuple(self._tokenize(version_str.lower())))

    def _tokenize(self, version_str: str) -> list[int | str]:
        """Tokenize Maven version string.

        Splits on separators (. - _) and processes each segment.
        Preserves separator type information for dash vs dot comparison.
        """
        tokens: list[int | str] = []

        # Tokenize while preserving separator context
        # Dash-separated parts get a "-" prefix marker in the token
        i = 0
        current = ""
        last_was_dash = False

        while i < len(version_str):
            char = version_str[i]

            if char == '.' or char == '-' or char == '_':
                # Process accumulated content
                if current:
                    token = self._process_token(current, last_was_dash)
                    tokens.append(token)
                    current = ""
                last_was_dash = (char == '-')
            else:
                current += char
            i += 1

        # Process final content
        if current:
            token = self._process_token(current, last_was_dash)
            tokens.append(token)

        return tokens

    def _process_token(self, token: str, preceded_by_dash: bool = False) -> int | str:
        """Process a token - convert to int if numeric, process qualifier if known.

        Args:
            token: The token string to process
            preceded_by_dash: Whether this token was preceded by a dash separator
        """
        if not token:
            return ""

        # Try integer conversion
        try:
            val = int(token)
            # For numbers after dash, we need to track this differently
            if preceded_by_dash:
                # Use a special marker for dash-separated numbers
                return f"d:{val}"
            return val
        except ValueError:
            pass

        # Check for known qualifier (exact match or prefix like rc1, alpha2)
        token_lower = token.lower()

        # Handle numbered qualifiers like rc1, alpha2, beta3
        for qual_name, qual_value in self._QUALIFIERS.items():
            if token_lower == qual_name:
                result = f"q:{qual_value}"
                if preceded_by_dash:
                    return f"qd:{qual_value}"
                return result
            if token_lower.startswith(qual_name):
                # Extract the numeric part after the qualifier
                suffix = token_lower[len(qual_name):]
                if suffix.isdigit():
                    # Return as tuple-like structure via special format
                    result = f"q:{qual_value}:{suffix}"
                    if preceded_by_dash:
                        return f"qd:{qual_value}:{suffix}"
                    return result

        # Raw string with dash marker
        if preceded_by_dash:
            return f"s:{token}"
        return token

    def __str__(self) -> str:
        """Convert tokens back to string."""
        return ".".join(str(t) for t in self.tokens)

    def __eq__(self, other: object) -> bool:
        """Compare two versions for equality."""
        if not isinstance(other, MavenVersion):
            return NotImplemented
        return self.tokens == other.tokens

    def __hash__(self) -> int:
        return hash(tuple(self.tokens))

    def _compare_tokens(self, other: MavenVersion) -> int:
        """Compare tokens between two versions."""
        a_tokens = self.tokens
        b_tokens = other.tokens

        max_len = max(len(a_tokens), len(b_tokens))
        for i in range(max_len):
            if i >= len(a_tokens):
                # a ended - check what b has left
                return self._compare_ending_with_tokens(a_tokens, b_tokens, i)
            if i >= len(b_tokens):
                # b ended - check what a has left
                return -self._compare_ending_with_tokens(b_tokens, a_tokens, i)

            a_tok = a_tokens[i]
            b_tok = b_tokens[i]

            # Same type comparison
            if isinstance(a_tok, int) and isinstance(b_tok, int):
                if a_tok != b_tok:
                    return -1 if a_tok < b_tok else 1
            elif isinstance(a_tok, str) and isinstance(b_tok, str):
                # Both strings - could be qualifiers, numbered qualifiers, or raw strings
                cmp = self._compare_string_tokens(a_tok, b_tok)
                if cmp != 0:
                    return cmp
            else:
                # Different types - int < string per Maven
                return -1 if isinstance(a_tok, int) else 1

        return 0

    def _compare_ending_with_tokens(
        self, shorter: tuple, longer: tuple, idx: int
    ) -> int:
        """Compare when one version has ended but other has more tokens.

        Returns: negative if shorter < longer, positive if shorter > longer
        """
        if idx >= len(longer):
            return 0

        # Check what remains in longer
        remaining = longer[idx:]

        # If remaining is only qualifiers, handle specially
        for tok in remaining:
            if isinstance(tok, str):
                # Extract qualifier info
                qual_type = self._get_qualifier_type(tok)
                if qual_type is not None:
                    # It's a qualifier - sp (7) means service pack > release
                    if qual_type == 7:  # sp
                        return -1  # release (shorter) < service pack
                    # Other qualifiers (alpha, beta, rc, snapshot) < release
                    return 1  # release (shorter) > qualifier

        # Default: shorter version is "more final" (greater) if longer has extra tokens
        # unless the extra tokens indicate a service pack
        return -1

    def _get_qualifier_type(self, token: str) -> int | None:
        """Extract qualifier type value from token, or None if not a qualifier."""
        if not isinstance(token, str):
            return None

        # Handle dash-qualifier prefix
        if token.startswith("qd:"):
            parts = token[3:].split(":")
            return int(parts[0]) if parts else None
        elif token.startswith("q:"):
            parts = token[2:].split(":")
            return int(parts[0]) if parts else None
        return None

    def _compare_string_tokens(self, a: str, b: str) -> int:
        """Compare two string tokens (qualifiers or raw strings)."""
        # Extract base type and dash marker
        a_is_dash = a.startswith(("qd:", "d:", "s:"))
        b_is_dash = b.startswith(("qd:", "d:", "s:"))

        # Normalize for comparison
        a_normalized = a
        b_normalized = b
        if a.startswith("qd:"):
            a_normalized = "q:" + a[3:]
        elif a.startswith(("d:", "s:")):
            a_normalized = a[2:]

        if b.startswith("qd:"):
            b_normalized = "q:" + b[3:]
        elif b.startswith(("d:", "s:")):
            b_normalized = b[2:]

        a_is_qual = a_normalized.startswith("q:")
        b_is_qual = b_normalized.startswith("q:")

        if a_is_qual and b_is_qual:
            # Both are qualifiers - compare qualifier values
            a_parts = a_normalized.split(":")
            b_parts = b_normalized.split(":")
            a_val = int(a_parts[1])
            b_val = int(b_parts[1])

            if a_val != b_val:
                return -1 if a_val < b_val else 1

            # Same qualifier type - compare numeric suffix if present
            a_suffix = int(a_parts[2]) if len(a_parts) > 2 else 0
            b_suffix = int(b_parts[2]) if len(b_parts) > 2 else 0
            if a_suffix != b_suffix:
                return -1 if a_suffix < b_suffix else 1

            # Same qualifier - check dash vs dot (dash < dot)
            if a_is_dash and not b_is_dash:
                return -1
            if b_is_dash and not a_is_dash:
                return 1
            return 0
        elif a_is_qual:
            # a is qualifier, b is not - qualifiers are less than release
            return -1
        elif b_is_qual:
            # b is qualifier, a is not - qualifiers are less than release
            return 1
        else:
            # Neither is qualifier - if same content, dash < dot
            if a_normalized == b_normalized:
                if a_is_dash and not b_is_dash:
                    return -1
                if b_is_dash and not a_is_dash:
                    return 1
                return 0
            # Lexical comparison
            if a_normalized != b_normalized:
                return -1 if a_normalized < b_normalized else 1
            return 0

    def __lt__(self, other: MavenVersion) -> bool:
        return self._compare_tokens(other) < 0

    def __le__(self, other: MavenVersion) -> bool:
        return self._compare_tokens(other) <= 0

    def __gt__(self, other: MavenVersion) -> bool:
        return self._compare_tokens(other) > 0

    def __ge__(self, other: MavenVersion) -> bool:
        return self._compare_tokens(other) >= 0


class VersionMatcher:
    """Match package versions against OSV affected ranges.

    Supports different version schemes based on ecosystem:
    - npm, crates.io (Cargo), NuGet: SEMVER
    - PyPI: PEP 440
    - Maven: Maven versioning scheme
    """

    def __init__(self, ecosystem: str) -> None:
        """Initialize matcher for an ecosystem.

        Args:
            ecosystem: Package ecosystem (npm, PyPI, crates.io, Maven, NuGet)
        """
        self.ecosystem = ecosystem.lower()

    def is_vulnerable(
        self,
        version: str,
        introduced: str | None,
        fixed: str | None,
    ) -> bool:
        """Check if a version is within the affected range.

        Args:
            version: The package version to check
            introduced: Version where vulnerability was introduced (None = unknown)
            fixed: Version where vulnerability was fixed (None = not fixed)

        Returns:
            True if version is vulnerable (introduced <= version < fixed)
        """
        if not version:
            return False

        # Special handling for "0" introduced version (means all versions)
        if introduced == "0" or introduced is None:
            introduced = "0"

        try:
            if self.ecosystem in ("npm", "crates.io", "nuget"):
                return self._match_semver(version, introduced, fixed)
            elif self.ecosystem == "pypi":
                return self._match_pep440(version, introduced, fixed)
            elif self.ecosystem == "maven":
                return self._match_maven(version, introduced, fixed)
            else:
                # Fallback to semver for unknown ecosystems
                return self._match_semver(version, introduced, fixed)
        except (ValueError, InvalidVersion):
            # Fall back to string comparison if parsing fails
            return self._match_string_fallback(version, introduced, fixed)

    def _match_semver(
        self, version: str, introduced: str, fixed: str | None
    ) -> bool:
        """Match using SEMVER comparison."""
        ver = SemverVersion(version)
        intro = SemverVersion(introduced)

        # Must be >= introduced
        if ver < intro:
            return False

        # If no fixed version, all versions >= introduced are vulnerable
        if fixed is None:
            return True

        fix = SemverVersion(fixed)
        return ver < fix

    def _match_pep440(
        self, version: str, introduced: str, fixed: str | None
    ) -> bool:
        """Match using PEP 440 version comparison."""
        ver = Pep440Version(version)
        intro = Pep440Version(introduced)

        # Must be >= introduced
        if ver < intro:
            return False

        # If no fixed version, all versions >= introduced are vulnerable
        if fixed is None:
            return True

        fix = Pep440Version(fixed)
        return ver < fix

    def _match_maven(
        self, version: str, introduced: str, fixed: str | None
    ) -> bool:
        """Match using Maven version comparison."""
        ver = MavenVersion(version)
        intro = MavenVersion(introduced)

        # Must be >= introduced
        if ver < intro:
            return False

        # If no fixed version, all versions >= introduced are vulnerable
        if fixed is None:
            return True

        fix = MavenVersion(fixed)
        return ver < fix

    def _match_string_fallback(
        self, version: str, introduced: str, fixed: str | None
    ) -> bool:
        """Fallback to string comparison when parsing fails."""
        # Simple string comparison - works for some cases
        if version < introduced:
            return False
        if fixed is not None and version >= fixed:
            return False
        return True


def matches_affected_range(
    ecosystem: str,
    version: str,
    introduced: str | None,
    fixed: str | None,
) -> bool:
    """Convenience function to check if a version matches an affected range.

    Args:
        ecosystem: Package ecosystem (npm, PyPI, crates.io, Maven, NuGet)
        version: The package version to check
        introduced: Version where vulnerability was introduced (None = all)
        fixed: Version where vulnerability was fixed (None = not fixed)

    Returns:
        True if version is vulnerable (introduced <= version < fixed)

    Example:
        >>> matches_affected_range("npm", "4.17.20", "0", "4.17.21")
        True  # CVE-2021-23337
    """
    matcher = VersionMatcher(ecosystem)
    return matcher.is_vulnerable(version, introduced, fixed)
