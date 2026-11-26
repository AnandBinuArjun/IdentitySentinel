"""Cycle-safe bounded Identity Graph and privilege escalation path analysis (Module 4 / M02)."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class GraphEdge:
    """Directed edge in the tenant-scoped identity graph carrying mandatory evidence provenance."""

    tenant_id: str
    source_node_id: str
    source_label: str
    source_type: str
    target_node_id: str
    target_label: str
    target_type: str
    edge_type: str  # MEMBER_OF | NESTED_INTO | ASSIGNED_ROLE | CAN_ASSUME_ROLE | APP_CREDENTIALS | OT_CONDUIT_ACCESS
    provider: str
    source_mode: str
    is_privileged_path: bool
    evidence_id: str
    explanation: str


@dataclass
class PrivilegePathResult:
    """Bounded shortest path from a starting identity to a privileged target with per-hop evidence."""

    start_node_id: str
    target_node_id: str
    target_label: str
    hops: list[GraphEdge] = field(default_factory=list)
    cycle_detected: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "start_node_id": self.start_node_id,
            "target_node_id": self.target_node_id,
            "target_label": self.target_label,
            "hop_count": len(self.hops),
            "cycle_detected": self.cycle_detected,
            "hops": [
                {
                    "source_node_id": h.source_node_id,
                    "source_label": h.source_label,
                    "target_node_id": h.target_node_id,
                    "target_label": h.target_label,
                    "edge_type": h.edge_type,
                    "provider": h.provider,
                    "evidence_id": h.evidence_id,
                    "explanation": h.explanation,
                }
                for h in self.hops
            ],
        }


class IdentityGraphEngine:
    """Tenant-isolated, cycle-safe identity graph traversal engine."""

    def __init__(self, tenant_id: str, edges: list[GraphEdge]) -> None:
        self.tenant_id = tenant_id
        self.edges: list[GraphEdge] = []
        self.adjacency: dict[str, list[GraphEdge]] = {}

        for edge in edges:
            if edge.tenant_id != tenant_id:
                raise PermissionError(
                    f"Cross-tenant graph edge rejected: edge tenant '{edge.tenant_id}' != '{tenant_id}'."
                )
            if not edge.evidence_id:
                raise ValueError(f"Graph edge {edge.source_node_id} -> {edge.target_node_id} missing evidence_id.")
            self.edges.append(edge)
            self.adjacency.setdefault(edge.source_node_id, []).append(edge)

    def find_privilege_paths(
        self,
        start_node_id: str | None = None,
        max_depth: int = 6,
    ) -> dict[str, Any]:
        """Perform bounded cycle-safe BFS traversal to discover inherited privilege paths."""
        start_nodes = (
            [start_node_id]
            if start_node_id is not None
            else sorted(self.adjacency.keys())
        )

        discovered_paths: list[PrivilegePathResult] = []
        cycles_encountered = 0

        for root in start_nodes:
            queue: deque[tuple[str, list[GraphEdge], set[str]]] = deque(
                [(root, [], {root})]
            )
            while queue:
                current_node, path_so_far, visited_in_branch = queue.popleft()
                if len(path_so_far) >= max_depth:
                    continue

                for edge in self.adjacency.get(current_node, []):
                    if edge.target_node_id in visited_in_branch:
                        cycles_encountered += 1
                        continue

                    new_path = [*path_so_far, edge]
                    if edge.is_privileged_path:
                        discovered_paths.append(
                            PrivilegePathResult(
                                start_node_id=root,
                                target_node_id=edge.target_node_id,
                                target_label=edge.target_label,
                                hops=new_path,
                                cycle_detected=cycles_encountered > 0,
                            )
                        )
                    queue.append(
                        (
                            edge.target_node_id,
                            new_path,
                            visited_in_branch | {edge.target_node_id},
                        )
                    )

        nodes_map: dict[str, dict[str, Any]] = {}
        for e in self.edges:
            nodes_map[e.source_node_id] = {
                "id": e.source_node_id,
                "label": e.source_label,
                "type": e.source_type,
                "provider": e.provider,
            }
            nodes_map[e.target_node_id] = {
                "id": e.target_node_id,
                "label": e.target_label,
                "type": e.target_type,
                "provider": e.provider,
            }

        return {
            "tenant_id": self.tenant_id,
            "node_count": len(nodes_map),
            "edge_count": len(self.edges),
            "cycles_safely_terminated": cycles_encountered,
            "nodes": list(nodes_map.values()),
            "edges": [
                {
                    "source_node_id": e.source_node_id,
                    "source_label": e.source_label,
                    "source_type": e.source_type,
                    "target_node_id": e.target_node_id,
                    "target_label": e.target_label,
                    "target_type": e.target_type,
                    "edge_type": e.edge_type,
                    "provider": e.provider,
                    "source_mode": e.source_mode,
                    "is_privileged_path": e.is_privileged_path,
                    "evidence_id": e.evidence_id,
                    "explanation": e.explanation,
                }
                for e in self.edges
            ],
            "privilege_paths": [p.to_dict() for p in discovered_paths],
        }
