![TrProof  Identity Attack Surface Auditor](docs/trproof-banner.png)

# TrProof

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg) [![PyPI version](https://img.shields.io/pypi/v/trproof)](https://pypi.org/project/trproof/)](LICENSE)

**TrProof** is a read-only, command-line security assessment tool for on-premises Active Directory and Microsoft Entra ID identity attack surfaces. It runs in under 10 minutes, requires no agents, and produces a cryptographically signed, self-contained one-page report that auditors and cyber-insurance reviewers can verify offline.

## Elevator pitch

- **Zero agents, zero database.** A single lightweight CLI.
- **Read-only.** Never writes, modifies passwords, or disables accounts.
- **Offline-capable for AD.** Works against a domain controller you can reach over LDAP/LDAPS.
- **Hybrid.** Unifies on-prem AD and Entra ID in an in-memory shortest-path attack graph.
- **Auditor-ready.** Ed25519-signed JSON + self-contained HTML, verifiable with `trproof-verify`.

## Safety & Ethics

- **Read-only guarantee.** TrProof only reads directory data. It never writes, modifies passwords, disables accounts, or installs agents.
- **Authorization required.** You must own or have explicit written authorization to audit the target environment. The CLI prompts for confirmation unless `--yes` is supplied.
- **Zero telemetry.** No data is sent anywhere. Collection happens in-memory and is written only to the output files you choose.
- **In-memory credentials only.** Passwords and tokens are held in process memory for the duration of the scan and are never persisted to disk by TrProof.

## Quickstart

### Linux / macOS one-liner

```bash
curl -sSL https://raw.githubusercontent.com/ebanatrm100/trproof/main/scripts/install.sh | bash
```

### Windows PowerShell one-liner

```powershell
irm https://raw.githubusercontent.com/ebanatrm100/trproof/main/scripts/install.ps1 | iex
```

### pip

```bash
pip install trproof
```

### Docker

```bash
docker run --rm -v "$PWD:/out" trproof scan --mock --yes -o /out
```

## CLI Examples

Scan on-premises AD:

```bash
trproof scan --ad --ldap dc01.corp.local -u audit-reader
```

Scan Microsoft Entra ID:

```bash
trproof scan --entra --tenant-id <tenant-id>
```

Hybrid AD + Entra scan:

```bash
trproof scan --ad --ldap dc01.corp.local -u audit-reader --entra --tenant-id <tenant-id>
```

Verify a report:

```bash
trproof-verify report.json
```

Use a custom signing key:

```bash
trproof scan --mock --yes --signing-key ./my_ed25519_priv.pem -o ./out
```

Mock scan (no network):

```bash
trproof scan --mock --yes
```

## Required least-privilege permissions

### Active Directory (read-only)

| Role / Account | Permissions |
|---|---|
| Standard Domain User or dedicated `audit-reader` | Read access to AD objects (users, groups, computers, OUs, ACLs, SPNs). No write, reset, or admin rights required. |
| Network | LDAPS (port 636) or LDAP (port 389) read-only connectivity to a domain controller. |

### Microsoft Entra ID (read-only Microsoft Graph scopes)

| Scope | Purpose |
|---|---|
| `User.Read.All` | Read user profiles and authentication methods |
| `Group.Read.All` | Read group membership |
| `Directory.Read.All` | Read directory roles and assignments |
| `RoleManagement.Read.Directory` | Read privileged role assignments |
| `Application.Read.All` | Read service principals and app registrations |

All scopes are **read-only**. TrProof never requests write scopes.

## Sample report preview

Terminal verdict and top-5 paths:

```
â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ TrProof Verdict â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
â”‚ Your identity attack surface: CRITICAL                                      â”‚
â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
Top 5 Ways a Phished Employee Could Reach Domain Admin / Global Admin:
Path 1 (3 steps): j.smith (no phishing-resistant MFA) â†’ member of 'HelpDesk' â†’
HelpDesk can reset passwords of 'svc-backup' â†’ svc-backup is Domain Admin.
```

Signed one-page report layout:

![TrProof sample signed report](docs/sample-report-preview.svg)

## Prior Art & Acknowledgments

TrProof builds on the foundational work of the AD and Entra ID security assessment community. We respectfully credit:

- **PingCastle** â€” pioneering AD security scoring and health checks.
- **Purple Knight** â€” comprehensive AD/Entra security assessment benchmarks.
- **EntraFalcon** â€” Entra ID-focused security assessment and reporting.
- **Guerrilla** â€” identity attack-path research and tooling.

What TrProof adds:

1. **Verdict-first plain-language UX** tailored for small-business sysadmins and non-specialists.
2. **Cryptographically signed (Ed25519), self-contained one-page HTML/JSON report** verifiable offline via `trproof-verify` for cyber-insurance and compliance audits.
3. **Unified hybrid on-premises AD + Entra ID in-memory shortest-path attack graph** in a single lightweight CLI with zero database dependencies.

## License

MIT. See [LICENSE](LICENSE).