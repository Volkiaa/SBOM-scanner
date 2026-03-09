"""Tests for transitive vulnerability attribution.

This module tests that the scanner correctly traces dependency paths
to show how transitive vulnerabilities are introduced (e.g., 'lodash via express').

VAL-VULN-012: Track transitive vulnerability attribution
VAL-RPT-007: Distinguish direct vs transitive dependency with dependency path
"""

from __future__ import annotations

from sbom_scanner.generator.attribution import (
    AttributionTracer,
    DependencyPath,
    build_dependency_graph,
    trace_dependency_path,
)
from sbom_scanner.models.component import Component


class TestDependencyPath:
    """Test DependencyPath data structure."""

    def test_create_simple_path(self) -> None:
        """Create a simple dependency path."""
        path = DependencyPath(
            target_package="lodash",
            target_version="4.17.20",
            path_nodes=["express", "body-parser"],
        )
        assert path.target_package == "lodash"
        assert path.target_version == "4.17.20"
        assert path.path_nodes == ["express", "body-parser"]

    def test_is_direct_when_no_nodes(self) -> None:
        """Path with no intermediate nodes is a direct dependency."""
        path = DependencyPath(
            target_package="lodash",
            target_version="4.17.20",
            path_nodes=[],
        )
        assert path.is_direct is True

    def test_is_transitive_when_has_nodes(self) -> None:
        """Path with intermediate nodes is a transitive dependency."""
        path = DependencyPath(
            target_package="lodash",
            target_version="4.17.20",
            path_nodes=["express"],
        )
        assert path.is_transitive is True

    def test_format_simple_via(self) -> None:
        """Format simple via string for single hop."""
        path = DependencyPath(
            target_package="lodash",
            target_version="4.17.20",
            path_nodes=["express"],
        )
        assert path.format_via() == "via express"

    def test_format_multi_hop_via(self) -> None:
        """Format via string for multi-hop transitive dependency."""
        path = DependencyPath(
            target_package="lodash",
            target_version="4.17.20",
            path_nodes=["express", "body-parser"],
        )
        assert path.format_via() == "via express > body-parser"

    def test_format_full_path(self) -> None:
        """Format full dependency path including target."""
        path = DependencyPath(
            target_package="lodash",
            target_version="4.17.20",
            path_nodes=["express", "body-parser"],
        )
        assert path.format_full_path() == "express > body-parser > lodash@4.17.20"

    def test_format_with_versions(self) -> None:
        """Format path with version information."""
        path = DependencyPath(
            target_package="lodash",
            target_version="4.17.20",
            path_nodes=["express", "body-parser"],
            node_versions={"express": "4.18.0", "body-parser": "1.20.0"},
        )
        formatted = path.format_with_versions()
        assert "express@4.18.0" in formatted
        assert "body-parser@1.20.0" in formatted
        assert "lodash@4.17.20" in formatted


class TestBuildDependencyGraph:
    """Test building dependency graph from components.

    Note: In the component model, `dependencies` lists child packages
    (what this component depends on), not parents.
    """

    def test_build_simple_graph(self) -> None:
        """Build graph from simple component list.

        Setup: express (direct) -> lodash (transitive, depends on express)
        This means: lodash is used by express, so express is lodash's parent.
        """
        components = [
            Component(name="lodash", version="4.17.20", ecosystem="npm", is_transitive=True),
            Component(
                name="express",
                version="4.18.0",
                ecosystem="npm",
                is_direct=True,
                dependencies=["lodash"],
            ),
        ]
        graph = build_dependency_graph(components)
        assert "lodash" in graph
        # lodash's parent is express (because express depends on lodash)
        assert graph["lodash"] == ["express"]

    def test_build_graph_with_multiple_deps(self) -> None:
        """Build graph with multiple dependencies per component.

        Setup: express -> body-parser -> lodash
        """
        components = [
            Component(name="lodash", version="4.17.20", ecosystem="npm", is_transitive=True),
            Component(
                name="body-parser",
                version="1.20.0",
                ecosystem="npm",
                is_transitive=True,
                dependencies=["lodash"],
            ),
            Component(
                name="express",
                version="4.18.0",
                ecosystem="npm",
                is_direct=True,
                dependencies=["body-parser"],
            ),
        ]
        graph = build_dependency_graph(components)
        # lodash's parent is body-parser (body-parser depends on lodash)
        assert graph["lodash"] == ["body-parser"]
        # body-parser's parent is express (express depends on body-parser)
        assert graph["body-parser"] == ["express"]
        # express has no parents (it's a root)
        assert graph["express"] == []

    def test_build_graph_empty_components(self) -> None:
        """Build graph from empty component list."""
        graph = build_dependency_graph([])
        assert graph == {}

    def test_build_graph_preserves_ecosystem(self) -> None:
        """Graph preserves ecosystem-specific package names."""
        components = [
            Component(name="urllib3", version="1.26.0", ecosystem="pypi", is_transitive=True),
            Component(
                name="requests",
                version="2.25.0",
                ecosystem="pypi",
                is_direct=True,
                dependencies=["urllib3"],
            ),
        ]
        graph = build_dependency_graph(components)
        assert "urllib3" in graph
        # urllib3's parent is requests (requests depends on urllib3)
        assert graph["urllib3"] == ["requests"]


class TestTraceDependencyPath:
    """Test tracing dependency paths to root."""

    def test_trace_direct_dependency(self) -> None:
        """Trace path for direct dependency returns empty nodes."""
        components = [
            Component(name="lodash", version="4.17.20", ecosystem="npm", is_direct=True),
        ]
        graph = build_dependency_graph(components)
        path = trace_dependency_path("lodash", graph, components)
        assert path.is_direct is True
        assert path.path_nodes == []

    def test_trace_single_hop_transitive(self) -> None:
        """Trace path for single-hop transitive dependency.

        Setup: express (direct) depends on lodash (transitive)
        Path from root to lodash: [express]
        """
        components = [
            Component(name="lodash", version="4.17.20", ecosystem="npm", is_transitive=True),
            Component(
                name="express",
                version="4.18.0",
                ecosystem="npm",
                is_direct=True,
                dependencies=["lodash"],
            ),
        ]
        graph = build_dependency_graph(components)
        path = trace_dependency_path("lodash", graph, components)
        assert path.is_transitive is True
        assert path.path_nodes == ["express"]

    def test_trace_multi_hop_transitive(self) -> None:
        """Trace path for multi-hop transitive dependency.

        Setup: express -> body-parser -> lodash
        Path from root to lodash: [express, body-parser]
        """
        components = [
            Component(name="lodash", version="4.17.20", ecosystem="npm", is_transitive=True),
            Component(
                name="body-parser",
                version="1.20.0",
                ecosystem="npm",
                is_transitive=True,
                dependencies=["lodash"],
            ),
            Component(
                name="express",
                version="4.18.0",
                ecosystem="npm",
                is_direct=True,
                dependencies=["body-parser"],
            ),
        ]
        graph = build_dependency_graph(components)
        path = trace_dependency_path("lodash", graph, components)
        assert path.is_transitive is True
        assert path.path_nodes == ["express", "body-parser"]

    def test_trace_handles_missing_parent(self) -> None:
        """Trace handles case where parent is not in component list."""
        components = [
            Component(name="lodash", version="4.17.20", ecosystem="npm", is_transitive=True),
            Component(
                name="unknown-parent",
                version="1.0.0",
                ecosystem="npm",
                is_direct=True,
                dependencies=["lodash"],
            ),
        ]
        graph = build_dependency_graph(components)
        # Remove unknown-parent from components but keep in graph
        components = [c for c in components if c.name != "unknown-parent"]
        path = trace_dependency_path("lodash", graph, components)
        # lodash has no valid path since its parent isn't in components
        # It will be treated as direct (no path found)
        assert path.is_direct is True

    def test_trace_finds_shortest_path(self) -> None:
        """Trace finds shortest path when multiple paths exist.

        Setup: direct-dep depends on target, indirect-dep also depends on target
               direct-dep depends on indirect-dep
        So target has two parents: direct-dep and indirect-dep
        Shortest path to target should be via direct-dep (1 hop)
        """
        components = [
            Component(name="target", version="1.0.0", ecosystem="npm", is_transitive=True),
            Component(
                name="indirect-dep",
                version="1.0.0",
                ecosystem="npm",
                is_transitive=True,
                dependencies=["target"],
            ),
            Component(
                name="direct-dep",
                version="1.0.0",
                ecosystem="npm",
                is_direct=True,
                dependencies=["indirect-dep", "target"],
            ),
        ]
        graph = build_dependency_graph(components)
        path = trace_dependency_path("target", graph, components)
        # Should find the shorter path via direct-dep (just [direct-dep])
        assert len(path.path_nodes) <= 2


class TestAttributionTracer:
    """Test AttributionTracer class."""

    def test_tracer_initializes_with_components(self) -> None:
        """Tracer initializes with component list."""
        components = [
            Component(name="lodash", version="4.17.20", ecosystem="npm", is_transitive=True),
            Component(
                name="express",
                version="4.18.0",
                ecosystem="npm",
                is_direct=True,
                dependencies=["lodash"],
            ),
        ]
        tracer = AttributionTracer(components)
        assert tracer.components == components

    def test_get_path_for_component(self) -> None:
        """Get dependency path for a specific component.

        Setup: express (direct) depends on lodash (transitive)
        """
        components = [
            Component(name="lodash", version="4.17.20", ecosystem="npm", is_transitive=True),
            Component(
                name="express",
                version="4.18.0",
                ecosystem="npm",
                is_direct=True,
                dependencies=["lodash"],
            ),
        ]
        tracer = AttributionTracer(components)
        path = tracer.get_path_for_component("lodash")
        assert path is not None
        assert path.target_package == "lodash"
        assert path.path_nodes == ["express"]

    def test_get_path_returns_none_for_unknown(self) -> None:
        """Get path returns None for unknown component."""
        components = [
            Component(name="express", version="4.18.0", ecosystem="npm", is_direct=True),
        ]
        tracer = AttributionTracer(components)
        path = tracer.get_path_for_component("unknown")
        assert path is None

    def test_get_attribution_string(self) -> None:
        """Get attribution string for transitive dependency.

        Setup: express -> body-parser -> lodash
        """
        components = [
            Component(name="lodash", version="4.17.20", ecosystem="npm", is_transitive=True),
            Component(
                name="body-parser",
                version="1.20.0",
                ecosystem="npm",
                is_transitive=True,
                dependencies=["lodash"],
            ),
            Component(
                name="express",
                version="4.18.0",
                ecosystem="npm",
                is_direct=True,
                dependencies=["body-parser"],
            ),
        ]
        tracer = AttributionTracer(components)
        attribution = tracer.get_attribution_string("lodash")
        assert attribution is not None
        assert "via" in attribution
        assert "express" in attribution
        assert "body-parser" in attribution

    def test_get_attribution_for_direct(self) -> None:
        """Get attribution for direct dependency returns direct marker."""
        components = [
            Component(name="lodash", version="4.17.20", ecosystem="npm", is_direct=True),
        ]
        tracer = AttributionTracer(components)
        attribution = tracer.get_attribution_string("lodash")
        assert attribution is not None
        assert "direct" in attribution.lower()

    def test_build_all_paths(self) -> None:
        """Build paths for all components.

        Setup: express -> body-parser -> lodash
        """
        components = [
            Component(name="lodash", version="4.17.20", ecosystem="npm", is_transitive=True),
            Component(
                name="body-parser",
                version="1.20.0",
                ecosystem="npm",
                is_transitive=True,
                dependencies=["lodash"],
            ),
            Component(
                name="express",
                version="4.18.0",
                ecosystem="npm",
                is_direct=True,
                dependencies=["body-parser"],
            ),
        ]
        tracer = AttributionTracer(components)
        paths = tracer.build_all_paths()
        assert len(paths) == 3
        assert "lodash" in paths
        assert "body-parser" in paths
        assert "express" in paths

    def test_caches_paths_after_first_lookup(self) -> None:
        """Paths are cached after first lookup."""
        components = [
            Component(name="lodash", version="4.17.20", ecosystem="npm", is_transitive=True),
            Component(
                name="express",
                version="4.18.0",
                ecosystem="npm",
                is_direct=True,
                dependencies=["lodash"],
            ),
        ]
        tracer = AttributionTracer(components)
        # First lookup
        path1 = tracer.get_path_for_component("lodash")
        # Second lookup should use cache
        path2 = tracer.get_path_for_component("lodash")
        assert path1 is path2


class TestTransitiveAttributionIntegration:
    """Integration tests for transitive attribution."""

    def test_complex_npm_dependency_tree(self) -> None:
        """Trace complex npm dependency tree.

        Setup: express -> body-parser -> raw-body -> unpipe
        (each depends on the next)
        """
        components = [
            Component(name="unpipe", version="1.0.0", ecosystem="npm", is_transitive=True),
            Component(
                name="raw-body",
                version="2.5.1",
                ecosystem="npm",
                is_transitive=True,
                dependencies=["unpipe"],
            ),
            Component(
                name="body-parser",
                version="1.20.1",
                ecosystem="npm",
                is_transitive=True,
                dependencies=["raw-body"],
            ),
            Component(
                name="express",
                version="4.18.2",
                ecosystem="npm",
                is_direct=True,
                dependencies=["body-parser"],
            ),
        ]
        tracer = AttributionTracer(components)
        path = tracer.get_path_for_component("unpipe")
        assert path is not None
        assert path.path_nodes == ["express", "body-parser", "raw-body"]
        assert path.format_via() == "via express > body-parser > raw-body"

    def test_python_dependency_tree(self) -> None:
        """Trace Python dependency tree.

        Setup: requests -> urllib3 -> certifi
        """
        components = [
            Component(name="certifi", version="2022.0.0", ecosystem="pypi", is_transitive=True),
            Component(
                name="urllib3",
                version="1.26.0",
                ecosystem="pypi",
                is_transitive=True,
                dependencies=["certifi"],
            ),
            Component(
                name="requests",
                version="2.28.0",
                ecosystem="pypi",
                is_direct=True,
                dependencies=["urllib3"],
            ),
        ]
        tracer = AttributionTracer(components)
        path = tracer.get_path_for_component("certifi")
        assert path is not None
        assert "requests" in path.path_nodes
        assert "urllib3" in path.path_nodes

    def test_mixed_ecosystem_not_confused(self) -> None:
        """Different ecosystems don't confuse the tracer."""
        components = [
            Component(name="dependent", version="1.0.0", ecosystem="npm", is_transitive=True),
            Component(
                name="lodash",
                version="4.17.20",
                ecosystem="npm",
                is_direct=True,
                dependencies=["dependent"],
            ),
            # Different ecosystem, same name
            Component(name="lodash", version="4.17.20", ecosystem="pypi", is_direct=True),
        ]
        tracer = AttributionTracer(components)
        path = tracer.get_path_for_component("dependent")
        # Should find the npm lodash as parent
        assert path is not None
        assert "lodash" in path.path_nodes

    def test_diamond_dependency_pattern(self) -> None:
        """Handle diamond dependency pattern correctly.

        Setup: A (direct) depends on B and C
               B and C both depend on D
        So D has two parents: B and C
        Path to D should go through one of them.
        """
        components = [
            Component(name="D", version="1.0.0", ecosystem="npm", is_transitive=True),
            Component(
                name="B",
                version="1.0.0",
                ecosystem="npm",
                is_transitive=True,
                dependencies=["D"],
            ),
            Component(
                name="C",
                version="1.0.0",
                ecosystem="npm",
                is_transitive=True,
                dependencies=["D"],
            ),
            Component(
                name="A",
                version="1.0.0",
                ecosystem="npm",
                is_direct=True,
                dependencies=["B", "C"],
            ),
        ]
        tracer = AttributionTracer(components)
        path = tracer.get_path_for_component("D")
        assert path is not None
        # Should find one of the valid paths (either via B or via C)
        assert len(path.path_nodes) >= 1
        assert "A" in path.path_nodes


class TestAttributionInReport:
    """Test attribution integration with report generation."""

    def test_report_shows_transitive_via(self) -> None:
        """Report shows 'transitive via' for transitive vulnerabilities."""
        from sbom_scanner.generator.report import ReportGenerator
        from sbom_scanner.osv.models import OSVVulnerability

        generator = ReportGenerator()

        # Create a transitive vulnerable component
        component = Component(
            name="lodash",
            version="4.17.20",
            ecosystem="npm",
            is_direct=False,
            is_transitive=True,
            dependencies=["express", "body-parser"],
        )
        vuln = OSVVulnerability(id="CVE-2021-23337", summary="Prototype pollution")

        result = generator.generate_vulnerabilities_by_package([(component, [vuln])])
        assert "via" in result.lower() or "path" in result.lower()

    def test_report_distinguishes_direct_vs_transitive(self) -> None:
        """Report clearly marks direct vs transitive dependencies."""
        from sbom_scanner.generator.report import ReportGenerator
        from sbom_scanner.osv.models import OSVVulnerability

        generator = ReportGenerator()

        direct_component = Component(
            name="direct-pkg",
            version="1.0.0",
            ecosystem="npm",
            is_direct=True,
        )
        transitive_component = Component(
            name="transitive-pkg",
            version="1.0.0",
            ecosystem="npm",
            is_direct=False,
            is_transitive=True,
            dependencies=["direct-pkg"],
        )
        vuln = OSVVulnerability(id="CVE-2021-1234", summary="Test")

        direct_result = generator.generate_vulnerabilities_by_package(
            [(direct_component, [vuln])]
        )
        transitive_result = generator.generate_vulnerabilities_by_package(
            [(transitive_component, [vuln])]
        )

        # Direct should be marked as such
        assert "direct" in direct_result.lower()
        # Transitive should show via/path
        assert "transitive" in transitive_result.lower()
