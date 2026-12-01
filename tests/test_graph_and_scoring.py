from __future__ import annotations

from pathlib import Path

import pytest

from trproof.cli import to_canonical_json
from trproof.graph.edges import AttackGraph
from trproof.models import (
    AssessmentReport,
    Finding,
    IdentityEdge,
    PrincipalNode,
    ScanBundle,
    Severity,
)
from trproof.scoring.engine import compute_verdict, sort_findings
from tests.fixtures.mock_environment import get_mock_scan_bundle


def test_mock_bundle_discovers_j_smith_attack_path() -> None:
    bundle = get_mock_scan_bundle()
    graph = AttackGraph(bundle)
    top_paths, all_paths = graph.find_shortest_paths()

    assert len(all_paths) == 1
    path = all_paths[0]
    assert path.nodes == ["j.smith", "HelpDesk", "svc-backup", "Domain Admins"]
    assert path.steps == 3
    assert "j.smith" in path.summary
    assert "→" in path.summary
    assert path.summary.startswith("Path 1 (3 steps): j.smith")
    assert len(top_paths) == 1


def test_compute_verdict_critical_override() -> None:
    findings = [
        Finding(
            id="F1",
            title="critical",
            severity=Severity.CRITICAL,
            source="ad",
            affected_count=1,
            affected_entities=["x"],
            why_it_matters="w",
            how_to_fix="f",
        )
    ]
    assert compute_verdict(findings, []) == Severity.CRITICAL


def test_compute_verdict_high_thresholds() -> None:
    high = Finding(
        id="H",
        title="high",
        severity=Severity.HIGH,
        source="ad",
        affected_count=1,
        affected_entities=["x"],
        why_it_matters="w",
        how_to_fix="f",
    )
    findings = [high, high, high]
    assert compute_verdict(findings, []) == Severity.HIGH

    medium = Finding(
        id="M",
        title="medium",
        severity=Severity.MEDIUM,
        source="ad",
        affected_count=1,
        affected_entities=["x"],
        why_it_matters="w",
        how_to_fix="f",
    )
    # 25+ score via many medium findings
    findings = [medium] * 7  # 7*4=28
    assert compute_verdict(findings, []) == Severity.HIGH


def test_compute_verdict_medium_thresholds() -> None:
    high = Finding(
        id="H",
        title="high",
        severity=Severity.HIGH,
        source="ad",
        affected_count=1,
        affected_entities=["x"],
        why_it_matters="w",
        how_to_fix="f",
    )
    assert compute_verdict([high], []) == Severity.MEDIUM

    medium = Finding(
        id="M",
        title="medium",
        severity=Severity.MEDIUM,
        source="ad",
        affected_count=1,
        affected_entities=["x"],
        why_it_matters="w",
        how_to_fix="f",
    )
    # 8+ score via two medium findings
    assert compute_verdict([medium, medium], []) == Severity.MEDIUM


def test_compute_verdict_low() -> None:
    low = Finding(
        id="L",
        title="low",
        severity=Severity.LOW,
        source="ad",
        affected_count=1,
        affected_entities=["x"],
        why_it_matters="w",
        how_to_fix="f",
    )
    assert compute_verdict([low], []) == Severity.LOW


def test_compute_verdict_path_bonus() -> None:
    low = Finding(
        id="L",
        title="low",
        severity=Severity.LOW,
        source="ad",
        affected_count=1,
        affected_entities=["x"],
        why_it_matters="w",
        how_to_fix="f",
    )
    from trproof.models import AttackPath

    paths = [
        AttackPath(rank=i, steps=1, summary="s", nodes=["a", "b"], edges=["e"])
        for i in range(3)
    ]
    # 3 paths * 5 = 15 capped, plus 1 low = 16 -> MEDIUM (>=8)
    assert compute_verdict([low], paths) == Severity.MEDIUM


def test_sort_findings_order() -> None:
    findings = [
        Finding(
            id="Z",
            title="low",
            severity=Severity.LOW,
            source="ad",
            affected_count=5,
            affected_entities=["x"],
            why_it_matters="w",
            how_to_fix="f",
        ),
        Finding(
            id="A",
            title="high",
            severity=Severity.HIGH,
            source="ad",
            affected_count=1,
            affected_entities=["x"],
            why_it_matters="w",
            how_to_fix="f",
        ),
        Finding(
            id="B",
            title="critical",
            severity=Severity.CRITICAL,
            source="ad",
            affected_count=10,
            affected_entities=["x"],
            why_it_matters="w",
            how_to_fix="f",
        ),
    ]
    sorted_ids = [f.id for f in sort_findings(findings)]
    assert sorted_ids == ["B", "A", "Z"]


def test_canonical_json_determinism(tmp_path) -> None:
    report = AssessmentReport(
        generated_at="2026-01-01T00:00:00+00:00",
        environment_label="mock",
        verdict=Severity.HIGH,
        top_paths=[],
        all_paths=[],
        findings=[],
        warnings=[],
    )
    c1 = to_canonical_json(report, output_path=tmp_path / "one.json")
    c2 = to_canonical_json(report, output_path=tmp_path / "two.json")
    assert c1 == c2
    assert "canonical_sha256" not in c1
    assert "signature_b64" not in c1
    assert "public_key_b64" not in c1


def test_find_shortest_paths_respects_max_depth() -> None:
    bundle = get_mock_scan_bundle()
    graph = AttackGraph(bundle)
    top_paths, all_paths = graph.find_shortest_paths(max_depth=2)
    assert all_paths == []  # j.smith path needs 3 steps


def test_find_shortest_paths_respects_max_display() -> None:
    bundle = get_mock_scan_bundle()
    graph = AttackGraph(bundle)
    top_paths, all_paths = graph.find_shortest_paths(max_display=0)
    assert top_paths == []
    assert len(all_paths) == 1
