from __future__ import annotations

from trproof.models import (
    CollectionWarning,
    Finding,
    IdentityEdge,
    PrincipalNode,
    ScanBundle,
    Severity,
)


def get_mock_scan_bundle() -> ScanBundle:
    """Return a realistic hybrid AD + Entra mock bundle for corp.local."""
    nodes = [
        # --- On-premises AD principals ---
        PrincipalNode(
            id="j.smith",
            name="j.smith",
            principal_type="user",
            source="ad",
            is_privileged=False,
            metadata={
                "sam_account_name": "j.smith",
                "display_name": "Jordan Smith",
                "department": "IT Support",
                "mfa": "none",
                "phishing_resistant_mfa": False,
                "member_of": ["HelpDesk"],
            },
        ),
        PrincipalNode(
            id="svc-backup",
            name="svc-backup",
            principal_type="service_principal",
            source="ad",
            is_privileged=True,
            metadata={
                "sam_account_name": "svc-backup",
                "service_principal_names": [
                    "MSSQLSvc/backup01.corp.local:1433",
                    "BackupAgent/backup01.corp.local",
                ],
                "admin_count": 1,
                "last_logon_days_ago": 135,
                "password_never_expires": True,
                "member_of": ["Domain Admins"],
            },
        ),
        PrincipalNode(
            id="admin-legacy",
            name="admin-legacy",
            principal_type="user",
            source="ad",
            is_privileged=True,
            metadata={
                "sam_account_name": "admin-legacy",
                "display_name": "Legacy Administrator",
                "user_account_control": "DONT_REQ_PREAUTH",
                "password_never_expires": True,
                "asrep_roastable": True,
            },
        ),
        PrincipalNode(
            id="HelpDesk",
            name="HelpDesk",
            principal_type="group",
            source="ad",
            is_privileged=False,
            metadata={"description": "IT help desk operators", "member_count": 6},
        ),
        PrincipalNode(
            id="Domain Admins",
            name="Domain Admins",
            principal_type="group",
            source="ad",
            is_privileged=True,
            metadata={"description": "Built-in AD administrative group", "member_count": 4},
        ),
        # --- Microsoft Entra ID principals ---
        PrincipalNode(
            id="g.admin",
            name="g.admin@corp.local",
            principal_type="user",
            source="entra",
            is_privileged=True,
            metadata={
                "display_name": "Grace Admin",
                "user_principal_name": "g.admin@corp.local",
                "roles": ["Global Administrator"],
                "mfa": "SMS only",
                "phishing_resistant_mfa": False,
            },
        ),
        PrincipalNode(
            id="ext.vendor",
            name="ext.vendor@vendor.example",
            principal_type="user",
            source="entra",
            is_privileged=True,
            metadata={
                "display_name": "External Vendor",
                "user_principal_name": "ext.vendor@vendor.example",
                "user_type": "Guest",
                "roles": ["Privileged Role Administrator"],
                "mfa": "none",
            },
        ),
        PrincipalNode(
            id="Global Administrator",
            name="Global Administrator",
            principal_type="role",
            source="entra",
            is_privileged=True,
            metadata={"description": "Entra ID built-in role with tenant-wide control"},
        ),
        PrincipalNode(
            id="Privileged Role Administrator",
            name="Privileged Role Administrator",
            principal_type="role",
            source="entra",
            is_privileged=True,
            metadata={"description": "Entra ID role that can assign other privileged roles"},
        ),
    ]

    edges = [
        IdentityEdge(
            source_id="j.smith",
            target_id="HelpDesk",
            relation="member_of",
            description="j.smith is a member of HelpDesk.",
        ),
        IdentityEdge(
            source_id="HelpDesk",
            target_id="svc-backup",
            relation="can_reset_password",
            description="HelpDesk can reset the svc-backup password.",
        ),
        IdentityEdge(
            source_id="svc-backup",
            target_id="Domain Admins",
            relation="member_of",
            description="svc-backup is a member of Domain Admins.",
        ),
        IdentityEdge(
            source_id="admin-legacy",
            target_id="Domain Admins",
            relation="has_asrep_roast",
            description="admin-legacy has DONT_REQ_PREAUTH and is AS-REP roastable, yielding Domain Admins access.",
        ),
        IdentityEdge(
            source_id="g.admin",
            target_id="Global Administrator",
            relation="has_sms_only_mfa",
            description="g.admin holds Global Administrator with SMS-only MFA.",
        ),
        IdentityEdge(
            source_id="ext.vendor",
            target_id="Privileged Role Administrator",
            relation="member_of",
            description="ext.vendor guest holds Privileged Role Administrator.",
        ),
    ]

    findings = [
        Finding(
            id="AD-KERBEROAST-001",
            title="Kerberoastable service account with Domain Admin rights",
            severity=Severity.CRITICAL,
            source="ad",
            affected_count=1,
            affected_entities=["svc-backup"],
            why_it_matters=(
                "Any authenticated domain user can request a service ticket for svc-backup and "
                "crack it offline. The account is a Domain Admin, so compromise leads to full "
                "domain takeover."
            ),
            how_to_fix=(
                "Remove svc-backup from Domain Admins, rotate its password, use a gMSA, and "
                "replace the SPN with a least-privilege service identity."
            ),
        ),
        Finding(
            id="AD-ASREP-001",
            title="AS-REP roastable legacy administrator",
            severity=Severity.HIGH,
            source="ad",
            affected_count=1,
            affected_entities=["admin-legacy"],
            why_it_matters=(
                "admin-legacy has DONT_REQ_PREAUTH set, allowing unauthenticated attackers to "
                "request an AS-REP and crack it offline. The account has privileged access."
            ),
            how_to_fix=(
                "Clear the DONT_REQ_PREAUTH flag, rotate the password, and review why the legacy "
                "account still requires pre-authentication exemption."
            ),
        ),
        Finding(
            id="AD-STALE-SVC-001",
            title="Stale privileged service account",
            severity=Severity.MEDIUM,
            source="ad",
            affected_count=1,
            affected_entities=["svc-backup"],
            why_it_matters=(
                "svc-backup has not logged on for more than 120 days and has a non-expiring "
                "password, increasing the window for undetected credential misuse."
            ),
            how_to_fix=(
                "Disable or delete the unused account, or migrate it to a gMSA with managed "
                "rotation and monitor its use."
            ),
        ),
        Finding(
            id="AD-HELPDESK-RESET-001",
            title="Help desk can reset a privileged service account password",
            severity=Severity.LOW,
            source="ad",
            affected_count=1,
            affected_entities=["HelpDesk"],
            why_it_matters=(
                "HelpDesk operators can reset svc-backup, which is a Domain Admin. A compromised "
                "help desk account can pivot into domain administration."
            ),
            how_to_fix=(
                "Remove the reset permission on privileged service accounts from HelpDesk and "
                "move it to a tiered administration group."
            ),
        ),
        Finding(
            id="ENTRA-GA-SMS-001",
            title="Global Administrator uses SMS-only MFA",
            severity=Severity.HIGH,
            source="entra",
            affected_count=1,
            affected_entities=["g.admin@corp.local"],
            why_it_matters=(
                "SMS-based MFA is vulnerable to SIM-swap and interception. A Global Administrator "
                "account with SMS-only MFA is a high-value target for tenant takeover."
            ),
            how_to_fix=(
                "Require phishing-resistant MFA such as FIDO2 or certificate-based authentication "
                "for all privileged Entra ID roles."
            ),
        ),
        Finding(
            id="ENTRA-GUEST-PRA-001",
            title="Guest account holds Privileged Role Administrator",
            severity=Severity.CRITICAL,
            source="entra",
            affected_count=1,
            affected_entities=["ext.vendor@vendor.example"],
            why_it_matters=(
                "An external guest can assign privileged roles, giving a third party the ability "
                "to escalate to Global Administrator and persist in the tenant."
            ),
            how_to_fix=(
                "Remove the Privileged Role Administrator assignment from the guest account and "
                "review all guest role assignments quarterly."
            ),
        ),
        Finding(
            id="ENTRA-PHISHABLE-001",
            title="User lacks phishing-resistant MFA",
            severity=Severity.MEDIUM,
            source="entra",
            affected_count=1,
            affected_entities=["j.smith@corp.local"],
            why_it_matters=(
                "Password-based accounts without phishing-resistant MFA are susceptible to "
                "credential phishing and token theft."
            ),
            how_to_fix=(
                "Enroll the user in phishing-resistant MFA and enforce authentication strength "
                "policies for all interactive sign-ins."
            ),
        ),
    ]

    warnings = [
        CollectionWarning(
            check_name="Unconstrained Delegation",
            source="ad",
            reason="Insufficient read access to OU=Tier0",
        ),
    ]

    return ScanBundle(
        nodes=nodes,
        edges=edges,
        findings=findings,
        warnings=warnings,
        metadata={
            "environment": "corp.local",
            "tenant_id": "00000000-0000-0000-0000-000000000000",
            "mode": "mock",
            "sources": ["ad", "entra"],
        },
    )
