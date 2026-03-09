"""Transitive vulnerability attribution module.

This module provides functionality to trace dependency paths from root
to vulnerable packages, showing how transitive vulnerabilities are introduced
(e.g., 'lodash via express > body-parser').

VAL-VULN-012: Track transitive vulnerability attribution
VAL-RPT-007: Distinguish direct vs transitive dependency with dependency path
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sbom_scanner.models.component import Component


@dataclass
class DependencyPath:
    """Represents a dependency path from root to a target package.

    Attributes:
        target_package: Name of the target/vulnerable package
        target_version: Version of the target package
        path_nodes: List of intermediate package names from root to parent
        node_versions: Optional mapping of package names to versions
    """

    target_package: str
    target_version: str | None = None
    path_nodes: list[str] = field(default_factory=list)
    node_versions: dict[str, str] = field(default_factory=dict)

    @property
    def is_direct(self) -> bool:
        """Check if this is a direct dependency (no intermediate nodes)."""
        return len(self.path_nodes) == 0

    @property
    def is_transitive(self) -> bool:
        """Check if this is a transitive dependency (has intermediate nodes)."""
        return len(self.path_nodes) > 0

    @property
    def depth(self) -> int:
        """Return the depth of the dependency chain."""
        return len(self.path_nodes)

    def format_via(self) -> str:
        """Format the path as a 'via' string.

        Returns:
            String like "via express" or "via express > body-parser"
        """
        if self.is_direct:
            return "direct dependency"
        return f"via {' > '.join(self.path_nodes)}"

    def format_full_path(self) -> str:
        """Format the full dependency path including target.

        Returns:
            String like "express > body-parser > lodash@4.17.20"
        """
        parts = list(self.path_nodes)
        target = self.target_package
        if self.target_version:
            target = f"{target}@{self.target_version}"
        parts.append(target)
        return " > ".join(parts)

    def format_with_versions(self) -> str:
        """Format the path with version information for all nodes.

        Returns:
            String like "express@4.18.0 > body-parser@1.20.0 > lodash@4.17.20"
        """
        parts = []
        for node in self.path_nodes:
            version = self.node_versions.get(node, "")
            if version:
                parts.append(f"{node}@{version}")
            else:
                parts.append(node)

        target = self.target_package
        if self.target_version:
            target = f"{target}@{self.target_version}"
        parts.append(target)

        return " > ".join(parts)

    def get_immediate_parent(self) -> str | None:
        """Get the immediate parent package (last node in path).

        Returns:
            Name of immediate parent or None if direct dependency
        """
        if self.is_direct:
            return None
        return self.path_nodes[-1]

    def get_root_dependency(self) -> str | None:
        """Get the root dependency (first node in path).

        Returns:
            Name of root dependency or None if direct dependency
        """
        if self.is_direct:
            return None
        return self.path_nodes[0]


def build_dependency_graph(components: list["Component"]) -> dict[str, list[str]]:
    """Build a dependency graph from components.

    The graph maps each package name to the list of packages that depend on it
    (i.e., its parents in the dependency tree).

    Args:
        components: List of components to build graph from

    Returns:
        Dictionary mapping package names to lists of parent package names
    """
    graph: dict[str, list[str]] = {}
    component_map: dict[str, "Component"] = {}

    # Build component map for quick lookup
    for component in components:
        component_map[component.name] = component
        # Also map by ecosystem-qualified name if available
        if component.ecosystem:
            component_map[f"{component.ecosystem}:{component.name}"] = component

    # Initialize graph with empty lists
    for component in components:
        graph[component.name] = []

    # Build reverse dependencies (child -> parents)
    for component in components:
        for dep_name in component.dependencies:
            # Find the dependency in our component list
            dep_component = component_map.get(dep_name)
            if dep_component is None:
                # Try with ecosystem prefix
                if component.ecosystem:
                    dep_component = component_map.get(f"{component.ecosystem}:{dep_name}")

            if dep_component:
                # This component depends on dep_component
                # So dep_component's parent list should include this component
                if component.name not in graph.get(dep_component.name, []):
                    if dep_component.name not in graph:
                        graph[dep_component.name] = []
                    graph[dep_component.name].append(component.name)

    return graph


def find_shortest_path(
    target: str,
    graph: dict[str, list[str]],
    direct_packages: set[str],
) -> list[str]:
    """Find the shortest path from any direct package to the target.

    Uses BFS to find the shortest path through the dependency graph.

    Args:
        target: Target package name
        graph: Dependency graph (package -> parents)
        direct_packages: Set of direct dependency package names

    Returns:
        List of package names representing the path from root to target's parent
    """
    if target in direct_packages:
        return []

    # BFS to find shortest path
    visited: set[str] = set()
    queue: list[tuple[str, list[str]]] = [(target, [])]

    while queue:
        current, path = queue.pop(0)

        if current in direct_packages:
            # Found path to a direct dependency
            return path[::-1]  # Reverse to get root -> target order

        if current in visited:
            continue
        visited.add(current)

        # Get parents of current node
        parents = graph.get(current, [])
        for parent in parents:
            if parent not in visited:
                new_path = path + [parent]
                queue.append((parent, new_path))

    # No path found, return empty list
    return []


def trace_dependency_path(
    target_package: str,
    graph: dict[str, list[str]],
    components: list["Component"],
) -> DependencyPath:
    """Trace the dependency path from root to a target package.

    Args:
        target_package: Name of the package to trace
        graph: Dependency graph (package -> parents)
        components: List of all components

    Returns:
        DependencyPath representing the traced path
    """
    # Build component map
    component_map: dict[str, "Component"] = {c.name: c for c in components}

    # Get target component
    target_component = component_map.get(target_package)
    if target_component is None:
        # Return empty path for unknown package
        return DependencyPath(target_package=target_package)

    # Find direct packages
    direct_packages = {
        c.name for c in components
        if c.is_direct or c.is_workspace
    }

    # If target is direct, return empty path
    if target_package in direct_packages:
        return DependencyPath(
            target_package=target_package,
            target_version=target_component.version,
            path_nodes=[],
        )

    # Find shortest path using BFS
    path_nodes = find_shortest_path(target_package, graph, direct_packages)

    # Build version mapping
    node_versions: dict[str, str] = {}
    for node in path_nodes:
        if node in component_map:
            node_versions[node] = component_map[node].version or ""

    return DependencyPath(
        target_package=target_package,
        target_version=target_component.version,
        path_nodes=path_nodes,
        node_versions=node_versions,
    )


class AttributionTracer:
    """Tracer for building and caching dependency attribution paths.

    This class provides efficient tracing of dependency paths by caching
    results and building the dependency graph once.
    """

    def __init__(self, components: list["Component"]) -> None:
        """Initialize the tracer with a list of components.

        Args:
            components: List of components to trace paths through
        """
        self.components = components
        self._graph: dict[str, list[str]] | None = None
        self._path_cache: dict[str, DependencyPath] = {}
        self._direct_packages: set[str] | None = None

    @property
    def graph(self) -> dict[str, list[str]]:
        """Get the dependency graph, building it if necessary."""
        if self._graph is None:
            self._graph = build_dependency_graph(self.components)
        return self._graph

    @property
    def direct_packages(self) -> set[str]:
        """Get set of direct package names."""
        if self._direct_packages is None:
            self._direct_packages = {
                c.name for c in self.components
                if c.is_direct or c.is_workspace
            }
        return self._direct_packages

    def get_path_for_component(self, package_name: str) -> DependencyPath | None:
        """Get the dependency path for a specific component.

        Args:
            package_name: Name of the package to trace

        Returns:
            DependencyPath or None if package not found
        """
        # Check cache first
        if package_name in self._path_cache:
            return self._path_cache[package_name]

        # Check if package exists in components
        component_names = {c.name for c in self.components}
        if package_name not in component_names:
            return None

        # Trace the path
        path = trace_dependency_path(package_name, self.graph, self.components)

        # Cache and return
        self._path_cache[package_name] = path
        return path

    def get_attribution_string(self, package_name: str) -> str | None:
        """Get an attribution string for a package.

        Args:
            package_name: Name of the package

        Returns:
            Attribution string like "transitive via express > body-parser"
            or "direct dependency", or None if package not found
        """
        path = self.get_path_for_component(package_name)
        if path is None:
            return None

        if path.is_direct:
            return "direct dependency"

        return f"transitive via {path.format_via()[4:]}"  # Remove "via " prefix

    def get_full_attribution(self, package_name: str) -> str | None:
        """Get full attribution with versions.

        Args:
            package_name: Name of the package

        Returns:
            Full attribution string with versions, or None if not found
        """
        path = self.get_path_for_component(package_name)
        if path is None:
            return None

        if path.is_direct:
            return (
                f"{package_name}@{path.target_version or 'unknown'} "
                f"(direct dependency)"
            )

        return (
            f"{package_name}@{path.target_version or 'unknown'} "
            f"(transitive via {path.format_with_versions()})"
        )

    def build_all_paths(self) -> dict[str, DependencyPath]:
        """Build paths for all components.

        Returns:
            Dictionary mapping package names to their dependency paths
        """
        paths: dict[str, DependencyPath] = {}
        for component in self.components:
            path = self.get_path_for_component(component.name)
            if path:
                paths[component.name] = path
        return paths

    def get_components_by_depth(self) -> dict[int, list[str]]:
        """Group components by their dependency depth.

        Returns:
            Dictionary mapping depth to list of package names at that depth
        """
        by_depth: dict[int, list[str]] = {}
        for component in self.components:
            path = self.get_path_for_component(component.name)
            if path:
                depth = path.depth
                if depth not in by_depth:
                    by_depth[depth] = []
                by_depth[depth].append(component.name)
        return by_depth

    def is_dependency_of(self, package_name: str, potential_parent: str) -> bool:
        """Check if a package is a dependency of another package.

        Args:
            package_name: Name of the package to check
            potential_parent: Name of the potential parent package

        Returns:
            True if package_name is in the dependency chain of potential_parent
        """
        path = self.get_path_for_component(package_name)
        if path is None:
            return False
        return potential_parent in path.path_nodes

    def clear_cache(self) -> None:
        """Clear the path cache."""
        self._path_cache.clear()
