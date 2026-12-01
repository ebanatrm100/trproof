"""Collectors package (Phase 2+)."""

from __future__ import annotations

from trproof.models import ScanBundle


def merge_scan_bundles(*bundles: ScanBundle) -> ScanBundle:
    """Merge AD and Entra scan bundles into one, deduplicating nodes by id."""
    nodes_by_id: dict[str, object] = {}
    edges: list = []
    findings: list = []
    warnings: list = []
    metadata: dict = {}

    for bundle in bundles:
        for node in bundle.nodes:
            nodes_by_id.setdefault(node.id, node)
        edges.extend(bundle.edges)
        findings.extend(bundle.findings)
        warnings.extend(bundle.warnings)
        metadata.update(bundle.metadata)

    return ScanBundle(
        nodes=list(nodes_by_id.values()),
        edges=edges,
        findings=findings,
        warnings=warnings,
        metadata=metadata,
    )
