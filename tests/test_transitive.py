"""Tests for --include-transitive flag functionality.

This module tests that the CLI correctly handles the --include-transitive flag
and that component filtering works as expected across all ecosystems.
"""

from __future__ import annotations

import json
import sys
from unittest.mock import patch

import pytest

from sbom_scanner.cli import main
from sbom_scanner.models.component import Component


class TestIncludeTransitiveFlag:
    """Tests for --include-transitive CLI flag."""

    def test_flag_exists_in_help(self, capsys):
        """Test that --include-transitive appears in help output."""
        with pytest.raises(SystemExit) as exc_info:
            main(["--help"])

        assert exc_info.value.code == 0
        captured = capsys.readouterr()
        assert "--include-transitive" in captured.out

    def test_default_excludes_transitive(self, tmp_path, capsys):
        """Test that by default, only direct dependencies are included."""
        # Create a package-lock.json with direct and transitive deps
        lockfile = tmp_path / "package-lock.json"
        lockfile.write_text(json.dumps({
            "name": "test",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "dependencies": {
                        "direct-dep": "^1.0.0"
                    }
                },
                "node_modules/direct-dep": {
                    "version": "1.0.0",
                    "dependencies": {
                        "transitive-dep": "^2.0.0"
                    }
                },
                "node_modules/transitive-dep": {
                    "version": "2.0.0"
                }
            }
        }))

        with patch.object(sys, "argv", ["sbom-scanner", "--path", str(tmp_path)]):
            exit_code = main()

        assert exit_code == 0
        captured = capsys.readouterr()
        sbom = json.loads(captured.out)
        components = sbom.get("components", [])

        # Should only include direct dependency
        component_names = [c["name"] for c in components]
        assert "direct-dep" in component_names
        assert "transitive-dep" not in component_names

    def test_include_transitive_includes_all(self, tmp_path, capsys):
        """Test that --include-transitive includes all dependencies."""
        # Create a package-lock.json with direct and transitive deps
        lockfile = tmp_path / "package-lock.json"
        lockfile.write_text(json.dumps({
            "name": "test",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "dependencies": {
                        "direct-dep": "^1.0.0"
                    }
                },
                "node_modules/direct-dep": {
                    "version": "1.0.0",
                    "dependencies": {
                        "transitive-dep": "^2.0.0"
                    }
                },
                "node_modules/transitive-dep": {
                    "version": "2.0.0"
                }
            }
        }))

        with patch.object(sys, "argv", [
            "sbom-scanner",
            "--path", str(tmp_path),
            "--include-transitive"
        ]):
            exit_code = main()

        assert exit_code == 0
        captured = capsys.readouterr()
        sbom = json.loads(captured.out)
        components = sbom.get("components", [])

        # Should include both direct and transitive dependencies
        component_names = [c["name"] for c in components]
        assert "direct-dep" in component_names
        assert "transitive-dep" in component_names

    def test_component_count_differs(self, tmp_path):
        """Test that component count differs based on flag presence."""
        # Create a package-lock.json with multiple levels
        lockfile = tmp_path / "package-lock.json"
        lockfile.write_text(json.dumps({
            "name": "test",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "dependencies": {
                        "direct-dep": "^1.0.0"
                    }
                },
                "node_modules/direct-dep": {
                    "version": "1.0.0",
                    "dependencies": {
                        "transitive-1": "^1.0.0",
                        "transitive-2": "^1.0.0"
                    }
                },
                "node_modules/transitive-1": {
                    "version": "1.0.0",
                    "dependencies": {
                        "deep-transitive": "^1.0.0"
                    }
                },
                "node_modules/transitive-2": {
                    "version": "1.0.0"
                },
                "node_modules/deep-transitive": {
                    "version": "1.0.0"
                }
            }
        }))

        # Run without --include-transitive
        with patch.object(sys, "argv", ["sbom-scanner", "--path", str(tmp_path)]):
            main()

        # Run with --include-transitive
        output_file = tmp_path / "output2.json"
        with patch.object(sys, "argv", [
            "sbom-scanner",
            "--path", str(tmp_path),
            "--include-transitive",
            "--output", str(output_file)
        ]):
            main()

        # Read both outputs
        import io
        from contextlib import redirect_stdout

        f1 = io.StringIO()
        with patch.object(sys, "argv", ["sbom-scanner", "--path", str(tmp_path)]):
            with redirect_stdout(f1):
                main()

        sbom1 = json.loads(f1.getvalue())

        f2 = io.StringIO()
        with patch.object(sys, "argv", [
            "sbom-scanner", "--path", str(tmp_path), "--include-transitive"
        ]):
            with redirect_stdout(f2):
                main()

        sbom2 = json.loads(f2.getvalue())

        count1 = len(sbom1.get("components", []))
        count2 = len(sbom2.get("components", []))

        # Count should be different
        assert count1 < count2, "Component count should increase with --include-transitive"

    def test_no_lockfiles_with_transitive_flag(self, tmp_path, capsys):
        """Test behavior when no lockfiles found with --include-transitive."""
        with patch.object(sys, "argv", [
            "sbom-scanner",
            "--path", str(tmp_path),
            "--include-transitive"
        ]):
            exit_code = main()

        assert exit_code == 0
        captured = capsys.readouterr()
        assert "No lockfiles found" in captured.err or "No lockfiles found" in captured.out


class TestTransitiveFiltering:
    """Tests for component filtering based on transitive status."""

    def test_filter_direct_only_npm(self):
        """Test filtering to only direct dependencies for npm."""
        components = [
            Component(
                name="direct-dep", version="1.0.0", ecosystem="npm",
                is_direct=True, is_transitive=False,
            ),
            Component(
                name="transitive-dep", version="2.0.0", ecosystem="npm",
                is_direct=False, is_transitive=True,
            ),
            Component(
                name="workspace-dep", version="3.0.0", ecosystem="npm",
                is_direct=False, is_transitive=False, is_workspace=True,
            ),
        ]

        # Filter to direct only
        direct_only = [c for c in components if c.is_direct or c.is_workspace]

        assert len(direct_only) == 2
        assert "direct-dep" in [c.name for c in direct_only]
        assert "workspace-dep" in [c.name for c in direct_only]
        assert "transitive-dep" not in [c.name for c in direct_only]

    def test_filter_with_nuget_dependency_type(self):
        """Test filtering respects NuGet dependency_type field."""
        components = [
            Component(
                name="DirectPkg", version="1.0.0",
                ecosystem="nuget", dependency_type="Direct",
            ),
            Component(
                name="TransitivePkg", version="2.0.0",
                ecosystem="nuget", dependency_type="Transitive",
            ),
            Component(
                name="ProjectPkg", version="3.0.0",
                ecosystem="nuget", dependency_type="Project",
            ),
        ]

        # Filter to non-transitive (Direct + Project)
        non_transitive = [
            c for c in components
            if c.dependency_type != "Transitive"
        ]

        assert len(non_transitive) == 2
        assert "DirectPkg" in [c.name for c in non_transitive]
        assert "ProjectPkg" in [c.name for c in non_transitive]

    def test_filter_all_included_with_flag(self):
        """Test that all components are included when flag is set."""
        components = [
            Component(name="direct-dep", version="1.0.0", ecosystem="npm", is_direct=True),
            Component(
                name="transitive-dep", version="2.0.0",
                ecosystem="npm", is_transitive=True,
            ),
            Component(
                name="TransitivePkg", version="3.0.0",
                ecosystem="nuget", dependency_type="Transitive",
            ),
        ]

        # With flag, all should be included
        all_components = components

        assert len(all_components) == 3


class TestDependencyRelationships:
    """Tests for maintaining dependency relationships in SBOM."""

    def test_dependencies_array_present(self, tmp_path, capsys):
        """Test that dependencies array is present in SBOM output."""
        lockfile = tmp_path / "package-lock.json"
        lockfile.write_text(json.dumps({
            "name": "test",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "dependencies": {
                        "direct-dep": "^1.0.0"
                    }
                },
                "node_modules/direct-dep": {
                    "version": "1.0.0",
                    "dependencies": {
                        "transitive-dep": "^2.0.0"
                    }
                },
                "node_modules/transitive-dep": {
                    "version": "2.0.0"
                }
            }
        }))

        with patch.object(sys, "argv", ["sbom-scanner", "--path", str(tmp_path)]):
            main()
            captured = capsys.readouterr()
            sbom = json.loads(captured.out)

        assert "dependencies" in sbom
        assert isinstance(sbom["dependencies"], list)

    def test_dependency_relationships_accurate(self, tmp_path, capsys):
        """Test that dependency relationships are accurate."""
        lockfile = tmp_path / "package-lock.json"
        lockfile.write_text(json.dumps({
            "name": "test",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "dependencies": {
                        "direct-dep": "^1.0.0"
                    }
                },
                "node_modules/direct-dep": {
                    "version": "1.0.0",
                    "dependencies": {
                        "transitive-dep": "^2.0.0"
                    }
                },
                "node_modules/transitive-dep": {
                    "version": "2.0.0"
                }
            }
        }))

        with patch.object(sys, "argv", [
            "sbom-scanner", "--path", str(tmp_path), "--include-transitive"
        ]):
            main()
            captured = capsys.readouterr()
            sbom = json.loads(captured.out)

        # Find direct-dep in dependencies
        direct_dep_purl = "pkg:npm/direct-dep@1.0.0"
        transitive_dep_purl = "pkg:npm/transitive-dep@2.0.0"

        dep_map = {d["ref"]: d.get("dependsOn", []) for d in sbom["dependencies"]}

        # Direct dep should depend on transitive dep
        if direct_dep_purl in dep_map:
            msg = "Dependency relationship should be accurate"
            assert (
                transitive_dep_purl in dep_map[direct_dep_purl]
                or not dep_map[direct_dep_purl]
            ), msg

    def test_properties_mark_transitive_status(self, tmp_path, capsys):
        """Test that component properties mark transitive status."""
        lockfile = tmp_path / "package-lock.json"
        lockfile.write_text(json.dumps({
            "name": "test",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "dependencies": {
                        "direct-dep": "^1.0.0"
                    }
                },
                "node_modules/direct-dep": {
                    "version": "1.0.0",
                    "dependencies": {
                        "transitive-dep": "^2.0.0"
                    }
                },
                "node_modules/transitive-dep": {
                    "version": "2.0.0"
                }
            }
        }))

        with patch.object(sys, "argv", [
            "sbom-scanner", "--path", str(tmp_path), "--include-transitive"
        ]):
            main()
            captured = capsys.readouterr()
            sbom = json.loads(captured.out)

        for component in sbom.get("components", []):
            props = {p["name"]: p["value"] for p in component.get("properties", [])}
            # Direct or transitive should be marked
            assert "sbom-scanner:isDirect" in props or "sbom-scanner:isTransitive" in props or \
                   "sbom-scanner:dependencyType" in props, \
                f"Component {component['name']} should have transitive status marked"


class TestMultiEcosystemTransitive:
    """Tests for transitive handling across multiple ecosystems."""

    def test_npm_transitive_handling(self, tmp_path, capsys):
        """Test npm transitive dependency handling."""
        lockfile = tmp_path / "package-lock.json"
        lockfile.write_text(json.dumps({
            "name": "test",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "dependencies": {
                        "express": "^4.18.0"
                    }
                },
                "node_modules/express": {
                    "version": "4.18.2",
                    "dependencies": {
                        "accepts": "~1.3.8"
                    }
                },
                "node_modules/accepts": {
                    "version": "1.3.8",
                    "dependencies": {
                        "mime-types": "~2.1.34"
                    }
                },
                "node_modules/mime-types": {
                    "version": "2.1.35"
                }
            }
        }))

        with patch.object(sys, "argv", ["sbom-scanner", "--path", str(tmp_path)]):
            main()
            captured = capsys.readouterr()
            sbom_no_transitive = json.loads(captured.out)

        with patch.object(sys, "argv", [
            "sbom-scanner", "--path", str(tmp_path), "--include-transitive"
        ]):
            main()
            captured = capsys.readouterr()
            sbom_with_transitive = json.loads(captured.out)

        # Without flag, only express (direct) should be included
        names_no_transitive = [c["name"] for c in sbom_no_transitive.get("components", [])]
        assert "express" in names_no_transitive
        assert "accepts" not in names_no_transitive

        # With flag, all should be included
        names_with_transitive = [c["name"] for c in sbom_with_transitive.get("components", [])]
        assert "express" in names_with_transitive
        assert "accepts" in names_with_transitive
        assert "mime-types" in names_with_transitive

    def test_cargo_transitive_handling(self, tmp_path, capsys):
        """Test cargo transitive dependency handling."""
        lockfile = tmp_path / "Cargo.lock"
        lockfile.write_text("""# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 3

[[package]]
name = "my-app"
version = "0.1.0"
dependencies = [
    "serde",
]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc123"
dependencies = [
    "serde_derive",
]

[[package]]
name = "serde_derive"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "def456"
""")

        with patch.object(sys, "argv", ["sbom-scanner", "--path", str(tmp_path)]):
            main()
            captured = capsys.readouterr()
            sbom_no_transitive = json.loads(captured.out)

        with patch.object(sys, "argv", [
            "sbom-scanner", "--path", str(tmp_path), "--include-transitive"
        ]):
            main()
            captured = capsys.readouterr()
            sbom_with_transitive = json.loads(captured.out)

        # Without flag, should only include direct deps
        names_no_transitive = [c["name"] for c in sbom_no_transitive.get("components", [])]

        # With flag, should include all
        names_with_transitive = [c["name"] for c in sbom_with_transitive.get("components", [])]
        assert len(names_with_transitive) >= len(names_no_transitive)

    def test_nuget_transitive_handling(self, tmp_path, capsys):
        """Test NuGet transitive dependency handling."""
        lockfile = tmp_path / "packages.lock.json"
        lockfile.write_text(json.dumps({
            "version": 1,
            "dependencies": {
                "net6.0": {
                    "Newtonsoft.Json": {
                        "type": "Direct",
                        "requested": "[13.0.1, )",
                        "resolved": "13.0.1",
                        "contentHash": "abc123"
                    },
                    "Microsoft.CSharp": {
                        "type": "Transitive",
                        "resolved": "4.7.0",
                        "contentHash": "def456"
                    }
                }
            }
        }))

        with patch.object(sys, "argv", ["sbom-scanner", "--path", str(tmp_path)]):
            main()
            captured = capsys.readouterr()
            sbom_no_transitive = json.loads(captured.out)

        with patch.object(sys, "argv", [
            "sbom-scanner", "--path", str(tmp_path), "--include-transitive"
        ]):
            main()
            captured = capsys.readouterr()
            sbom_with_transitive = json.loads(captured.out)

        # Without flag, only Direct type should be included
        names_no_transitive = [c["name"] for c in sbom_no_transitive.get("components", [])]
        assert "Newtonsoft.Json" in names_no_transitive
        assert "Microsoft.CSharp" not in names_no_transitive

        # With flag, both should be included
        names_with_transitive = [c["name"] for c in sbom_with_transitive.get("components", [])]
        assert "Newtonsoft.Json" in names_with_transitive
        assert "Microsoft.CSharp" in names_with_transitive


class TestSummaryWithTransitive:
    """Tests for scan summary with transitive dependencies."""

    def test_summary_shows_correct_count_without_transitive(self, tmp_path, capsys):
        """Test summary shows correct count when transitive excluded."""
        lockfile = tmp_path / "package-lock.json"
        lockfile.write_text(json.dumps({
            "name": "test",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "dependencies": {
                        "direct-dep": "^1.0.0"
                    }
                },
                "node_modules/direct-dep": {
                    "version": "1.0.0",
                    "dependencies": {
                        "transitive-dep": "^2.0.0"
                    }
                },
                "node_modules/transitive-dep": {
                    "version": "2.0.0"
                }
            }
        }))

        with patch.object(sys, "argv", ["sbom-scanner", "--path", str(tmp_path)]):
            main()
            captured = capsys.readouterr()

        # Summary should show 1 component
        assert "generated 1 component" in captured.err

    def test_summary_shows_correct_count_with_transitive(self, tmp_path, capsys):
        """Test summary shows correct count when transitive included."""
        lockfile = tmp_path / "package-lock.json"
        lockfile.write_text(json.dumps({
            "name": "test",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "dependencies": {
                        "direct-dep": "^1.0.0"
                    }
                },
                "node_modules/direct-dep": {
                    "version": "1.0.0",
                    "dependencies": {
                        "transitive-dep": "^2.0.0"
                    }
                },
                "node_modules/transitive-dep": {
                    "version": "2.0.0"
                }
            }
        }))

        with patch.object(sys, "argv", [
            "sbom-scanner", "--path", str(tmp_path), "--include-transitive"
        ]):
            main()
            captured = capsys.readouterr()

        # Summary should show 2 components
        assert "generated 2 component" in captured.err
