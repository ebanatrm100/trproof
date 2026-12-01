from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

from trproof.models import AssessmentReport, ScanBundle

console = Console()

AUTHORIZATION_NOTICE = (
    "AUTHORIZATION REQUIRED: You must own or have explicit written authorization to audit this environment."
)
READ_ONLY_NOTICE = (
    "Read-only enforcement: never writes, modifies passwords, or disables accounts; "
    "no endpoint agents; no credential storage beyond session memory; offline-capable for AD."
)


def show_safety_banner() -> None:
    banner_text = f"{READ_ONLY_NOTICE}\n\n{AUTHORIZATION_NOTICE}"
    console.print(Panel(banner_text, title="TrProof Safety & Ethics", border_style="yellow"))


def confirm_authorization(yes: bool) -> None:
    if yes:
        return
    confirmed = click.confirm(
        "Confirm you are authorized to scan this environment?",
        default=False,
    )
    if not confirmed:
        raise click.ClickException("Authorization not confirmed. Aborting scan.")


def to_canonical_json(
    report: AssessmentReport, output_path: Optional[Path] = None
) -> str:
    """Return deterministic canonical JSON and write a pretty-printed report file."""
    data = report.model_dump()
    for field in ("canonical_sha256", "signature_b64", "public_key_b64"):
        data.pop(field, None)

    canonical = json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )

    if output_path is None:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        output_path = Path(f"trproof-report-{timestamp}.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report.model_dump(), indent=2, sort_keys=True, ensure_ascii=False),
        encoding="utf-8",
    )

    return canonical


@click.group()
def main() -> None:
    """TrProof - read-only identity security assessment CLI."""


@main.command("scan")
@click.option("--ad", is_flag=True, help="Enable on-premises AD scan")
@click.option("--ldap", "ldap_host", type=str, help="LDAP server hostname/IP (e.g. dc01.corp.local)")
@click.option("--port", type=int, default=636, show_default=True, help="LDAP port")
@click.option("--use-ssl/--no-ssl", default=True, show_default=True, help="Use LDAPS")
@click.option("--base-dn", type=str, help="Search base DN (auto-discovered if omitted)")
@click.option("-u", "--username", type=str, help="AD username (e.g. audit-reader or CORP\\audit-reader)")
@click.option("-p", "--password", type=str, default=None, help="AD password (prompted if omitted)")
@click.option("--entra", is_flag=True, help="Enable Microsoft Entra ID scan")
@click.option("--tenant-id", type=str, help="Entra Tenant ID")
@click.option("--client-id", type=str, help="Optional custom Entra App Client ID")
@click.option("--mock", is_flag=True, help="Run using tests.fixtures.mock_environment.get_mock_scan_bundle() without network calls")
@click.option("--signing-key", type=click.Path(path_type=Path, exists=False), help="Path to Ed25519 private key PEM")
@click.option("-o", "--output-dir", type=click.Path(path_type=Path), default=Path("."), show_default=True, help="Directory for HTML and JSON output")
@click.option("-y", "--yes", is_flag=True, help="Acknowledge authorization banner non-interactively")
def scan(
    ad: bool,
    ldap_host: Optional[str],
    port: int,
    use_ssl: bool,
    base_dn: Optional[str],
    username: Optional[str],
    password: Optional[str],
    entra: bool,
    tenant_id: Optional[str],
    client_id: Optional[str],
    mock: bool,
    signing_key: Optional[Path],
    output_dir: Path,
    yes: bool,
) -> None:
    """Run a read-only identity security assessment scan."""
    show_safety_banner()

    if not any([ad, entra, mock]):
        raise click.UsageError("At least one of --ad, --entra, or --mock must be provided.")

    confirm_authorization(yes)

    if ad and not mock and password is None:
        password = click.prompt("AD password", hide_input=True, confirmation_prompt=False)

    if mock:
        _run_mock_scan(output_dir)
        return

    if entra and not tenant_id:
        raise click.UsageError("--tenant-id is required when --entra is enabled.")

    bundles: list[ScanBundle] = []
    labels: list[str] = []

    if ad:
        ldap_server = ldap_host or "dc01.corp.local"
        bundles.append(_collect_ad_bundle(username, password, ldap_server, port, use_ssl, base_dn))
        labels.append(ldap_server)

    if entra:
        bundles.append(_collect_entra_bundle(tenant_id or "", client_id))
        labels.append(tenant_id or "entra")

    if len(bundles) == 1:
        bundle = bundles[0]
    else:
        bundle = merge_scan_bundles(*bundles)

    _write_bundle(bundle, " + ".join(labels), output_dir)


def _collect_ad_bundle(
    username: Optional[str],
    password: Optional[str],
    ldap_host: str,
    port: int,
    use_ssl: bool,
    base_dn: Optional[str],
) -> ScanBundle:
    from trproof.collectors.ad import ADCollector
    from trproof.models import ScanBundle

    pwd = password
    if not pwd:
        pwd = click.prompt("AD password", hide_input=True, confirmation_prompt=False)

    collector = ADCollector(
        server=ldap_host,
        username=username or "audit-reader",
        password=pwd,
        port=port,
        use_ssl=use_ssl,
        base_dn=base_dn,
        timeout=10,
    )

    try:
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console) as progress:
            task_id = progress.add_task("Connecting to AD...", total=None)

            def progress_cb(label: str) -> None:
                progress.update(task_id, description=label)

            bundle: ScanBundle = collector.collect(progress_cb)
    except ConnectionError as exc:
        raise click.ClickException(f"Connection error: {exc}") from exc

    console.print("[green]AD scan complete.[/green]")
    return bundle


def _collect_entra_bundle(tenant_id: str, client_id: Optional[str]) -> ScanBundle:
    from trproof.collectors.entra import EntraCollector

    collector = EntraCollector(
        tenant_id=tenant_id,
        client_id=client_id,
        timeout=15,
    )

    def message_callback(message: str) -> None:
        console.print(message)

    try:
        collector.authenticate(message_callback)
    except PermissionError as exc:
        raise click.ClickException(f"Entra authentication error: {exc}") from exc

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console) as progress:
        task_id = progress.add_task("Connecting to Entra ID...", total=None)

        def progress_cb(label: str) -> None:
            progress.update(task_id, description=label)

        bundle = collector.collect(progress_cb)

    console.print("[green]Entra scan complete.[/green]")
    return bundle


def _write_bundle(bundle: ScanBundle, environment_label: str, output_dir: Path) -> None:
    from trproof.graph.edges import AttackGraph
    from trproof.scoring.engine import compute_verdict, sort_findings

    console.print(
        f"Nodes: {len(bundle.nodes)} | Edges: {len(bundle.edges)} | "
        f"Findings: {len(bundle.findings)} | Warnings: {len(bundle.warnings)}"
    )

    if bundle.warnings:
        console.print("[yellow]Collection warnings (could not check):[/yellow]")
        for w in bundle.warnings:
            console.print(f"  • {w.check_name} ({w.reason})")

    for f in bundle.findings:
        console.print(f"  [{f.severity.value}] {f.id}: {f.title} (affected: {f.affected_count})")

    graph = AttackGraph(bundle)
    top_paths, all_paths = graph.find_shortest_paths(max_display=5, max_depth=8)
    verdict = compute_verdict(bundle.findings, all_paths)
    sorted_findings = sort_findings(bundle.findings)

    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    html_path = output_dir / f"trproof-report-{timestamp}.html"
    json_path = output_dir / f"trproof-report-{timestamp}.json"

    html_path.write_text(
        "<html><body><h1>TrProof Report (Stub)</h1><p>Phase 1 placeholder.</p></body></html>",
        encoding="utf-8",
    )

    report = AssessmentReport(
        generated_at=datetime.now(timezone.utc).isoformat(),
        environment_label=environment_label,
        verdict=verdict,
        top_paths=top_paths,
        all_paths=all_paths,
        findings=sorted_findings,
        warnings=bundle.warnings,
    )
    to_canonical_json(report, output_path=json_path)

    # Terminal UX
    color = {
        "CRITICAL": "red",
        "HIGH": "orange1",
        "MEDIUM": "yellow",
        "LOW": "green",
    }.get(verdict.value, "white")
    console.print(
        Panel(
            f"Your identity attack surface: {verdict.value}",
            title="TrProof Verdict",
            border_style=color,
        )
    )

    console.print("Top 5 Ways a Phished Employee Could Reach Domain Admin / Global Admin:")
    if top_paths:
        for path in top_paths:
            console.print(path.summary)
    else:
        console.print("No direct attack paths to Tier-0 administrators found.")

    console.print(f"Full JSON report: {_display_path(json_path)}")
    console.print(f"HTML report: {html_path.as_posix()}")


def _display_path(path: Path) -> str:
    text = path.as_posix()
    if not path.is_absolute() and not text.startswith("./"):
        return "./" + text
    return text


def _run_mock_scan(output_dir: Path) -> None:
    try:
        from tests.fixtures.mock_environment import get_mock_scan_bundle
    except ModuleNotFoundError:
        import sys
        from pathlib import Path

        cwd = str(Path.cwd())
        if cwd not in sys.path:
            sys.path.insert(0, cwd)
        from tests.fixtures.mock_environment import get_mock_scan_bundle

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        progress.add_task("Running mock scan...", total=None)
        bundle = get_mock_scan_bundle()

    console.print("[green]Mock scan complete.[/green]")
    _write_bundle(bundle, "mock-corp.local", output_dir)


@main.command("verify")
@click.argument("report_json_path", type=click.Path(path_type=Path, exists=True, dir_okay=False))
@click.option("--public-key", type=click.Path(path_type=Path, exists=False), default=None, help="Path to Ed25519 public key PEM")
def verify(report_json_path: Path, public_key: Optional[Path]) -> None:
    """Verify a TrProof report JSON file (Phase 1 stub)."""
    try:
        report = AssessmentReport.model_validate_json(report_json_path.read_text(encoding="utf-8"))
    except Exception as exc:  # pragma: no cover - exercised via invalid input cases as needed
        raise click.ClickException(f"Failed to parse report: {exc}") from exc

    console.print("[STUB] Loaded report schema v1.0")
    console.print(f"Report: {report_json_path.as_posix()}")
    console.print(f"Environment: {report.environment_label}")
    console.print(f"Verdict: {report.verdict.value}")
    if public_key is not None:
        console.print(f"Public key (stub, not verified): {public_key.as_posix()}")


def verify_main() -> None:
    """Standalone entry point for trproof-verify."""
    # Delegate to the verify command; Click handles argv.
    import sys

    sys.argv[0] = "trproof-verify"
    verify.main(standalone_mode=True)


if __name__ == "__main__":
    main()