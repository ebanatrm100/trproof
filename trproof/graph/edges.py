"""In-memory attack graph and BFS shortest-path finder (Phase 4)."""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any, Dict, List, Set, Tuple

from trproof.models import AttackPath, PrincipalNode, ScanBundle


CROWN_JEWEL_NAMES = {
    "Domain Admins",
    "Enterprise Admins",
    "Administrators",
    "Global Administrator",
    "Privileged Role Administrator",
}

ENTRY_RELATIONS = {
    "has_MFA_gap",
    "is_kerberoastable",
    "is_kerberoastable_with_admin_equiv",
    "has_asrep_roast",
    "has_weak_delegation",
    "member_of",
    "can_reset_password",
    "consented_risky_app",
    "privileged_guest",
}

CRITICAL_EDGE_RELATIONS = {
    "has_MFA_gap",
    "is_kerberoastable_with_admin_equiv",
    "has_weak_delegation",
    "can_reset_password",
}

CROWN_SINGULAR = {
    "Domain Admins": "Domain Admin",
    "Enterprise Admins": "Enterprise Admin",
    "Administrators": "Administrator",
    "Global Administrator": "Global Admin",
    "Privileged Role Administrator": "Privileged Role Admin",
}


def _is_phishing_resistant(node: PrincipalNode) -> bool:
    metadata = node.metadata or {}
    if metadata.get("phishing_resistant_mfa") is False:
        return False
    mfa = str(metadata.get("mfa", "")).strip().lower()
    if mfa in {"none", "sms only", "sms-only"}:
        return False
    return True


def _edge_phrase(edge_relation: str, source: str, target: str) -> str:
    if edge_relation == "member_of":
        if target in CROWN_SINGULAR:
            return f"{source} is {CROWN_SINGULAR[target]}"
        return f"member of '{target}'"
    if edge_relation == "can_reset_password":
        return f"{source} can reset passwords of '{target}'"
    if edge_relation == "has_MFA_gap":
        return f"{source} has no phishing-resistant MFA"
    if edge_relation == "is_kerberoastable":
        return f"{source} is Kerberoastable"
    if edge_relation == "is_kerberoastable_with_admin_equiv":
        return f"{source} is Kerberoastable with admin-equivalent rights"
    if edge_relation == "has_asrep_roast":
        return f"{source} is AS-REP roastable"
    if edge_relation == "has_weak_delegation":
        return f"{source} has weak delegation"
    if edge_relation == "consented_risky_app":
        return f"{source} consented a risky app"
    if edge_relation == "privileged_guest":
        return f"{source} is a privileged guest"
    return f"{source} -> {target} ({edge_relation})"


class AttackGraph:
    """Directed in-memory graph used for shortest attack-path discovery."""

    def __init__(self, bundle: ScanBundle) -> None:
        self.bundle = bundle
        self.nodes: Dict[str, PrincipalNode] = {node.id: node for node in bundle.nodes}
        self.adjacency: Dict[str, List[Any]] = defaultdict(list)
        for edge in bundle.edges:
            self.adjacency[edge.source_id].append(edge)

        # Terminal crown jewels: named targets plus privileged nodes with no
        # outbound edges (i.e. they are endpoints rather than stepping stones).
        outgoing_sources = {edge.source_id for edge in bundle.edges}
        self.crown_jewel_ids: Set[str] = set()
        for node in bundle.nodes:
            if node.name in CROWN_JEWEL_NAMES or node.id in CROWN_JEWEL_NAMES:
                self.crown_jewel_ids.add(node.id)
            elif node.is_privileged and node.id not in outgoing_sources:
                self.crown_jewel_ids.add(node.id)

        # Entry nodes are non-crown-jewel, non-privileged user/service
        # principals that have at least one outbound edge using an attack relation.
        self.entry_ids: List[str] = []
        for node in bundle.nodes:
            if node.id in self.crown_jewel_ids:
                continue
            if node.is_privileged:
                continue
            if node.principal_type not in ("user", "service_principal"):
                continue
            outbound = self.adjacency.get(node.id, [])
            if any(getattr(edge, "relation", None) in ENTRY_RELATIONS for edge in outbound):
                self.entry_ids.append(node.id)

    def find_shortest_paths(
        self, max_display: int = 5, max_depth: int = 8
    ) -> Tuple[List[AttackPath], List[AttackPath]]:
        discovered: List[Tuple[List[str], List[str]]] = []

        for start in self.entry_ids:
            queue: deque = deque()
            queue.append((start, [start], []))
            visited: Set[str] = {start}

            while queue:
                node_id, node_ids, edge_relations = queue.popleft()
                depth = len(node_ids) - 1

                if node_id in self.crown_jewel_ids and node_id != start:
                    if depth <= max_depth:
                        discovered.append((list(node_ids), list(edge_relations)))
                    continue

                if depth >= max_depth:
                    continue

                for edge in self.adjacency.get(node_id, []):
                    target_id = getattr(edge, "target_id", None)
                    if not target_id or target_id in node_ids:
                        continue
                    if target_id in visited:
                        continue
                    relation = getattr(edge, "relation", "")
                    visited.add(target_id)
                    queue.append(
                        (
                            target_id,
                            node_ids + [target_id],
                            edge_relations + [relation],
                        )
                    )

        # Deduplicate identical node sequences.
        unique: Dict[Tuple[str, ...], Tuple[List[str], List[str]]] = {}
        for node_ids, edge_relations in discovered:
            key = tuple(node_ids)
            if key not in unique:
                unique[key] = (node_ids, edge_relations)

        # Build path records and rank them.
        records: List[Dict[str, Any]] = []
        for node_ids, edge_relations in unique.values():
            start_node = self.nodes.get(node_ids[0])
            start_name = start_node.name if start_node else node_ids[0]
            start_label = start_name
            if start_node is not None and not _is_phishing_resistant(start_node):
                start_label = f"{start_name} (no phishing-resistant MFA)"

            phrase_parts: List[str] = [start_label]
            for relation, source_id, target_id in zip(
                edge_relations, node_ids, node_ids[1:]
            ):
                source_node = self.nodes.get(source_id)
                target_node = self.nodes.get(target_id)
                source_name = source_node.name if source_node else source_id
                target_name = target_node.name if target_node else target_id
                phrase_parts.append(_edge_phrase(relation, source_name, target_name))

            records.append(
                {
                    "nodes": list(node_ids),
                    "edges": list(edge_relations),
                    "steps": len(node_ids) - 1,
                    "critical_weight": sum(
                        1 for relation in edge_relations if relation in CRITICAL_EDGE_RELATIONS
                    ),
                    "start_name": start_name,
                    "phrase_parts": phrase_parts,
                }
            )

        records.sort(
            key=lambda r: (
                r["steps"],
                -r["critical_weight"],
                r["start_name"],
                r["nodes"],
                r["edges"],
            )
        )

        paths: List[AttackPath] = []
        for index, record in enumerate(records, start=1):
            summary = (
                f"Path {index} ({record['steps']} steps): "
                + " → ".join(record["phrase_parts"])
                + "."
            )
            paths.append(
                AttackPath(
                    rank=index,
                    steps=record["steps"],
                    summary=summary,
                    nodes=record["nodes"],
                    edges=record["edges"],
                )
            )

        return paths[: max(0, max_display)], paths
