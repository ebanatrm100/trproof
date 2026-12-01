"""Weighted risk scoring engine (Phase 4)."""

from __future__ import annotations

from typing import List

from trproof.models import AttackPath, Finding, Severity


SEVERITY_WEIGHTS = {
    Severity.HIGH: 10,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
}

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


def compute_verdict(findings: List[Finding], paths: List[AttackPath]) -> Severity:
    """Return the overall verdict using worst-first rules and a weighted score."""
    if any(finding.severity == Severity.CRITICAL for finding in findings):
        return Severity.CRITICAL

    score = sum(SEVERITY_WEIGHTS.get(finding.severity, 0) for finding in findings)
    score += min(15, 5 * len(paths))

    high_count = sum(1 for finding in findings if finding.severity == Severity.HIGH)

    if score >= 25 or high_count >= 3:
        return Severity.HIGH
    if score >= 8 or high_count >= 1:
        return Severity.MEDIUM
    return Severity.LOW


def sort_findings(findings: List[Finding]) -> List[Finding]:
    """Sort findings by severity, affected count descending, then id ascending."""
    return sorted(
        findings,
        key=lambda finding: (
            _SEVERITY_ORDER[finding.severity],
            -finding.affected_count,
            finding.id,
        ),
    )
