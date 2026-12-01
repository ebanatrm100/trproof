"""Self-contained HTML report renderer for TrProof."""

from __future__ import annotations

import html
from datetime import datetime
from pathlib import Path

from trproof.models import AssessmentReport


def _escape(value: object) -> str:
    return html.escape(str(value), quote=True)


def _scan_date(generated_at: str) -> str:
    try:
        return datetime.fromisoformat(generated_at.replace("Z", "+00:00")).strftime(
            "%Y-%m-%d"
        )
    except ValueError:
        return str(generated_at)[:10]


def _source_label(source: str) -> str:
    if source == "ad":
        return "AD"
    if source == "entra":
        return "Entra"
    return _escape(source)


def _verdict_color(verdict: str) -> str:
    return {
        "CRITICAL": "#dc2626",
        "HIGH": "#ea580c",
        "MEDIUM": "#ca8a04",
        "LOW": "#16a34a",
    }.get(verdict, "#374151")


def render_html_report(report: AssessmentReport, output_path: Path) -> Path:
    verdict = report.verdict.value
    verdict_color = _verdict_color(verdict)
    scan_date = _scan_date(report.generated_at)

    path_items = "".join(
        f"<li>{_escape(path.summary)}</li>" for path in report.top_paths
    )
    if not path_items:
        path_items = "<li>No direct attack paths to Tier-0 administrators found.</li>"

    finding_rows = []
    for finding in report.findings:
        finding_rows.append(
            "<tr>"
            f"<td><span class=\"chip severity-{_escape(finding.severity.value.lower())}\">{_escape(finding.severity.value)}</span></td>"
            f"<td>{_escape(finding.title)}</td>"
            f"<td>{_source_label(finding.source)}</td>"
            f"<td>{finding.affected_count}</td>"
            f"<td>{_escape(finding.why_it_matters)}</td>"
            f"<td>{_escape(finding.how_to_fix)}</td>"
            "</tr>"
        )
    findings_table = "".join(finding_rows) or (
        "<tr><td colspan=\"6\">No findings.</td></tr>"
    )

    warnings_section = ""
    if report.warnings:
        warning_items = "".join(
            f"<li>{_escape(w.check_name)} ({_escape(w.reason)})</li>"
            for w in report.warnings
        )
        warnings_section = (
            "<section class=\"warnings\">"
            "<h2>Could not check</h2>"
            f"<ul>{warning_items}</ul>"
            "</section>"
        )

    digest = _escape(report.canonical_sha256)
    public_key_fingerprint = _escape(report.public_key_b64[:24] + "...")

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Identity attack surface as of {_escape(scan_date)}</title>
<style>
:root {{
  --bg: #f8fafc;
  --card: #ffffff;
  --text: #0f172a;
  --muted: #475569;
  --border: #cbd5e1;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  padding: 24px;
  font-family: "Segoe UI", Arial, sans-serif;
  color: var(--text);
  background: var(--bg);
  line-height: 1.45;
}}
.container {{ max-width: 1100px; margin: 0 auto; }}
header {{ margin-bottom: 20px; }}
h1 {{ margin: 0 0 12px; font-size: 24px; }}
h2 {{ margin: 18px 0 8px; font-size: 18px; border-bottom: 1px solid var(--border); padding-bottom: 4px; }}
.badge {{
  display: inline-block;
  padding: 10px 18px;
  border-radius: 999px;
  color: #ffffff;
  font-weight: 700;
  font-size: 18px;
  background: {verdict_color};
  margin-bottom: 8px;
}}
.meta {{ color: var(--muted); font-size: 13px; }}
.card {{
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px;
  margin-bottom: 16px;
}}
.paths ol {{ margin: 8px 0 0 20px; }}
table {{
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}}
th, td {{
  border: 1px solid var(--border);
  padding: 8px;
  vertical-align: top;
  text-align: left;
}}
th {{ background: #e2e8f0; }}
.chip {{
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  color: #ffffff;
  font-size: 11px;
  font-weight: 700;
}}
.severity-critical {{ background: #dc2626; }}
.severity-high {{ background: #ea580c; }}
.severity-medium {{ background: #ca8a04; }}
.severity-low {{ background: #16a34a; }}
footer {{
  margin-top: 20px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
  color: var(--muted);
  font-size: 12px;
}}
@media print {{
  body {{ padding: 12mm; background: #ffffff; }}
  .card {{ box-shadow: none; }}
  table {{ font-size: 11px; }}
  footer {{ page-break-inside: avoid; }}
}}
</style>
</head>
<body>
<div class="container">
<header>
<h1>Identity attack surface as of {_escape(scan_date)}</h1>
<div class="badge">Your identity attack surface: {_escape(verdict)}</div>
<div class="meta">Environment: {_escape(report.environment_label)}</div>
<div class="meta">Scan timestamp: {_escape(report.generated_at)}</div>
</header>

<section class="card">
<h2>Top 5 Attack Paths</h2>
<ol>{path_items}</ol>
</section>

<section class="card">
<h2>Findings</h2>
<table>
<thead>
<tr>
<th>Severity</th>
<th>Finding Title</th>
<th>Source</th>
<th>Affected Count</th>
<th>Why this matters</th>
<th>How to fix</th>
</tr>
</thead>
<tbody>
{findings_table}
</tbody>
</table>
</section>

{warnings_section}

<footer>
<h2>Auditor Verification</h2>
<p>Signed with Ed25519 — verify with trproof-verify</p>
<p>SHA-256: {digest}</p>
<p>Public Key: {public_key_fingerprint}</p>
</footer>
</div>
</body>
</html>
"""

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(document, encoding="utf-8")
    return output_path


# Backwards-friendly alias for older stub name.
render_html = render_html_report