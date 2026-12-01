from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from trproof.cli import to_canonical_json
from trproof.graph.edges import AttackGraph
from trproof.models import AssessmentReport, Finding, Severity
from trproof.report.html import render_html_report
from trproof.report.signing import (
    canonical_payload_bytes,
    sign_report,
    verify_report,
)
from trproof.scoring.engine import compute_verdict, sort_findings
from tests.fixtures.mock_environment import get_mock_scan_bundle


def _make_mock_report() -> AssessmentReport:
    bundle = get_mock_scan_bundle()
    graph = AttackGraph(bundle)
    top_paths, all_paths = graph.find_shortest_paths()
    return AssessmentReport(
        generated_at="2026-01-01T00:00:00+00:00",
        environment_label="mock-corp.local",
        verdict=compute_verdict(bundle.findings, all_paths),
        top_paths=top_paths,
        all_paths=all_paths,
        findings=sort_findings(bundle.findings),
        warnings=bundle.warnings,
    )


def test_sign_and_verify_mock_report(tmp_path: Path) -> None:
    report = _make_mock_report()
    signed = sign_report(report)
    report_path = tmp_path / "report.json"
    report_path.write_text(
        json.dumps(signed.model_dump(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    status, message = verify_report(report_path)
    assert status == "VALID"
    assert "Verified" in message


def test_tampered_verdict_returns_tampered(tmp_path: Path) -> None:
    report = _make_mock_report()
    signed = sign_report(report)
    report_path = tmp_path / "report.json"
    report_path.write_text(
        json.dumps(signed.model_dump(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    data = json.loads(report_path.read_text(encoding="utf-8"))
    data["verdict"] = "LOW" if data["verdict"] != "LOW" else "HIGH"
    report_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    assert verify_report(report_path)[0] == "TAMPERED"


def test_tampered_finding_title_returns_tampered(tmp_path: Path) -> None:
    report = _make_mock_report()
    signed = sign_report(report)
    report_path = tmp_path / "report.json"
    report_path.write_text(
        json.dumps(signed.model_dump(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    data = json.loads(report_path.read_text(encoding="utf-8"))
    data["findings"][0]["title"] = data["findings"][0]["title"] + " (tampered)"
    report_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    assert verify_report(report_path)[0] == "TAMPERED"


def test_wrong_public_key_returns_tampered(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization

    report = _make_mock_report()
    signed = sign_report(report)
    report_path = tmp_path / "report.json"
    report_path.write_text(
        json.dumps(signed.model_dump(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    wrong_key = ed25519.Ed25519PrivateKey.generate().public_key()
    wrong_pub_path = tmp_path / "wrong.pub.pem"
    wrong_pub_path.write_bytes(
        wrong_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    assert verify_report(report_path, public_key_path=wrong_pub_path)[0] == "TAMPERED"


def test_malformed_json_returns_invalid(tmp_path: Path) -> None:
    report_path = tmp_path / "bad.json"
    report_path.write_text("{not valid json", encoding="utf-8")
    assert verify_report(report_path)[0] == "INVALID"


def test_canonical_payload_excludes_signature_fields() -> None:
    report = _make_mock_report()
    signed = sign_report(report)
    payload = canonical_payload_bytes(signed).decode("utf-8")
    assert "canonical_sha256" not in payload
    assert "signature_b64" not in payload
    assert "public_key_b64" not in payload


def test_render_html_report_requirements(tmp_path: Path) -> None:
    report = sign_report(_make_mock_report())
    html_path = tmp_path / "report.html"
    render_html_report(report, html_path)
    content = html_path.read_text(encoding="utf-8")

    assert "Identity attack surface as of" in content
    assert "Signed with Ed25519 — verify with trproof-verify" in content
    assert "<script src=" not in content
    assert '<link rel="stylesheet" href=' not in content
    assert "http://" not in content
    assert "https://" not in content
    assert "@media print" in content


def test_render_html_report_escapes_script(tmp_path: Path) -> None:
    report = AssessmentReport(
        generated_at="2026-01-01T00:00:00+00:00",
        environment_label="mock",
        verdict=Severity.HIGH,
        top_paths=[],
        all_paths=[],
        findings=[
            Finding(
                id="X",
                title="<script>alert(1)</script>",
                severity=Severity.HIGH,
                source="ad",
                affected_count=1,
                affected_entities=["<script>alert(1)</script>"],
                why_it_matters="w",
                how_to_fix="f",
            )
        ],
        warnings=[],
    )
    signed = sign_report(report)
    html_path = tmp_path / "report.html"
    render_html_report(signed, html_path)
    content = html_path.read_text(encoding="utf-8")

    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in content


def test_render_html_report_warnings_section(tmp_path: Path) -> None:
    from trproof.models import CollectionWarning

    report = AssessmentReport(
        generated_at="2026-01-01T00:00:00+00:00",
        environment_label="mock",
        verdict=Severity.LOW,
        top_paths=[],
        all_paths=[],
        findings=[],
        warnings=[
            CollectionWarning(check_name="Unconstrained Delegation", source="ad", reason="no access")
        ],
    )
    signed = sign_report(report)
    html_path = tmp_path / "report.html"
    render_html_report(signed, html_path)
    content = html_path.read_text(encoding="utf-8")

    assert "Could not check" in content
    assert "Unconstrained Delegation (no access)" in content