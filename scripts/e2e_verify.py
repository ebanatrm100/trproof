#!/usr/bin/env python3
"""End-to-end verification for TrProof."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
    )


def find_report(outdir: Path, suffix: str) -> Path:
    matches = sorted(outdir.glob(f"trproof-report-*{suffix}"))
    if not matches:
        raise FileNotFoundError(f"No {suffix} report found in {outdir}")
    return matches[-1]


def check_mock_flow(project_root: Path) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        outdir = Path(tmp) / "out"
        outdir.mkdir()

        print("== Mock scan ==")
        result = run(
            [sys.executable, "-m", "trproof.cli", "scan", "--mock", "--yes", "-o", str(outdir)],
            cwd=project_root,
        )
        if result.returncode != 0:
            print(result.stdout)
            print(result.stderr)
            raise SystemExit(f"Mock scan failed (exit {result.returncode})")
        print("Mock scan: OK")

        json_path = find_report(outdir, ".json")
        html_path = find_report(outdir, ".html")

        # Verify VALID
        print("== Verify (expect VALID) ==")
        result = run([sys.executable, "-m", "trproof.cli", "verify", str(json_path)], cwd=project_root)
        print(result.stdout.strip())
        if result.returncode != 0 or "VALID" not in result.stdout:
            print(result.stderr)
            raise SystemExit("Expected VALID verification failed")

        # Tamper
        print("== Tamper check (expect TAMPERED) ==")
        data = json.loads(json_path.read_text(encoding="utf-8"))
        original_verdict = data.get("verdict")
        data["verdict"] = "LOW" if original_verdict != "LOW" else "HIGH"
        tampered_path = outdir / "tampered.json"
        tampered_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        result = run([sys.executable, "-m", "trproof.cli", "verify", str(tampered_path)], cwd=project_root)
        print(result.stdout.strip())
        if "TAMPERED" not in result.stdout or result.returncode == 0:
            print(result.stderr)
            raise SystemExit("Expected TAMPERED verification did not behave as expected")

        # HTML validation
        print("== HTML validation ==")
        html = html_path.read_text(encoding="utf-8")
        required_markers = [
            "<!DOCTYPE html",
            "Identity attack surface",
            "Top 5",
            "Findings",
            "Auditor Verification",
            "Signed with Ed25519",
            "@media print",
        ]
        for marker in required_markers:
            if marker not in html:
                raise SystemExit(f"HTML missing required marker: {marker}")

        script_tags = re.findall(r"<script\b[^>]*>", html, flags=re.IGNORECASE)
        link_tags = re.findall(r"<link\b[^>]*>", html, flags=re.IGNORECASE)
        for tag in script_tags:
            if re.search(r"\bsrc\s*=\s*['\"]https?://", tag, flags=re.IGNORECASE):
                raise SystemExit(f"External script URL found: {tag}")
        for tag in link_tags:
            if re.search(r"\bhref\s*=\s*['\"]https?://", tag, flags=re.IGNORECASE):
                raise SystemExit(f"External link URL found: {tag}")

        print("HTML validation: OK")
        print("Mock end-to-end: PASS")


def check_live_flow(project_root: Path, args: argparse.Namespace) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        outdir = Path(tmp) / "out"
        outdir.mkdir()

        cmd = [sys.executable, "-m", "trproof.cli", "scan", "--yes", "-o", str(outdir)]
        if args.ldap:
            cmd = [sys.executable, "-m", "trproof.cli", "scan", "--ad", "--ldap", args.ldap, "--yes", "-o", str(outdir)]
            if args.username:
                cmd += ["-u", args.username]
            if args.password:
                cmd += ["-p", args.password]
        elif args.tenant_id:
            cmd = [sys.executable, "-m", "trproof.cli", "scan", "--entra", "--tenant-id", args.tenant_id, "--yes", "-o", str(outdir)]
            if args.client_id:
                cmd += ["--client-id", args.client_id]
        else:
            return

        print("== Live scan ==")
        result = run(cmd, cwd=project_root)
        print(result.stdout)
        if result.returncode != 0:
            print(result.stderr)
            raise SystemExit(f"Live scan failed (exit {result.returncode})")

        json_path = find_report(outdir, ".json")
        result = run([sys.executable, "-m", "trproof.cli", "verify", str(json_path)], cwd=project_root)
        print(result.stdout.strip())
        if result.returncode != 0 or "VALID" not in result.stdout:
            print(result.stderr)
            raise SystemExit("Live report verification failed")
        print("Live end-to-end: PASS")


def main() -> int:
    parser = argparse.ArgumentParser(description="TrProof end-to-end verification")
    parser.add_argument("--ldap", help="LDAP host for live AD smoke test")
    parser.add_argument("--tenant-id", help="Entra tenant id for live smoke test")
    parser.add_argument("--username", help="AD username for live smoke test")
    parser.add_argument("--password", help="AD password for live smoke test")
    parser.add_argument("--client-id", help="Entra client id for live smoke test")
    args = parser.parse_args()

    project_root = Path(__file__).resolve().parent.parent

    check_mock_flow(project_root)
    if args.ldap or args.tenant_id:
        check_live_flow(project_root, args)

    print("All end-to-end checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())