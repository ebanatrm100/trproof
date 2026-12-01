"""Read-only Microsoft Entra ID collector (Phase 3)."""

from __future__ import annotations

import datetime as _dt
from typing import Any, Callable, Dict, Iterable, List, Optional, Set

import msal
import requests

from trproof.models import (
    CollectionWarning,
    Finding,
    IdentityEdge,
    PrincipalNode,
    ScanBundle,
    Severity,
)


DEFAULT_CLIENT_ID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"

GRAPH_SCOPES = [
    "User.Read.All",
    "Directory.Read.All",
    "Policy.Read.All",
    "AuditLog.Read.All",
    "Reports.Read.All",
    "Application.Read.All",
    "RoleManagement.Read.Directory",
]

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_BETA = "https://graph.microsoft.com/beta"
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"

PRIVILEGED_ROLE_NAMES = [
    "Global Administrator",
    "Privileged Role Administrator",
    "Security Administrator",
    "Exchange Administrator",
    "SharePoint Administrator",
    "User Administrator",
    "Cloud Application Administrator",
]
_PRIVILEGED_ROLE_LOOKUP = {name.lower() for name in PRIVILEGED_ROLE_NAMES}

PHISHING_RESISTANT_METHODS = {
    "fido2",
    "windowshelloforbusiness",
    "microsoftauthenticatorpasswordless",
}
SMS_VOICE_METHODS = {"sms", "voicemobile", "voicealternatemobile"}

HIGH_RISK_GRAPH_PERMISSIONS = {
    "mail.read": "Mail.Read",
    "mail.readwrite": "Mail.ReadWrite",
    "files.read.all": "Files.Read.All",
    "files.readwrite.all": "Files.ReadWrite.All",
    "rolemanagement.readwrite.directory": "RoleManagement.ReadWrite.Directory",
    "directory.readwrite.all": "Directory.ReadWrite.All",
    "application.readwrite.all": "Application.ReadWrite.All",
}
_CRITICAL_GRAPH_PERMISSIONS = {
    "rolemanagement.readwrite.directory",
    "directory.readwrite.all",
}

MICROSOFT_FIRST_PARTY_APP_IDS = {
    GRAPH_APP_ID,
    "00000002-0000-0000-c000-000000000000",  # Azure AD Graph
    "00000006-0000-0000-c000-000000000000",  # Microsoft Intune
    "0000000a-0000-0000-c000-000000000000",  # Microsoft Intune
    "797f4846-ba00-4fd7-ba43-dac1f8f63013",  # Azure Service Management
}


class GraphPermissionError(Exception):
    """Raised when Microsoft Graph returns HTTP 403 (Authorization_RequestDenied)."""

    def __init__(self, url: str, message: str = "Authorization_RequestDenied") -> None:
        super().__init__(f"{message}: {url}")
        self.url = url
        self.message = message


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple, set)) else [value]


def _parse_datetime(value: Any) -> Optional[_dt.datetime]:
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = _dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return parsed


class EntraCollector:
    """Collects read-only Entra ID posture data from Microsoft Graph."""

    CHECK_LABELS = {
        "_check_privileged_roles_and_mfa": "Privileged roles and MFA (_check_privileged_roles_and_mfa)",
        "_check_legacy_auth_conditional_access": "Legacy authentication conditional access (_check_legacy_auth_conditional_access)",
        "_check_stale_and_overprivileged_apps": "Stale and overprivileged apps (_check_stale_and_overprivileged_apps)",
        "_check_privileged_guests": "Privileged guests (_check_privileged_guests)",
    }

    def __init__(
        self,
        tenant_id: str,
        client_id: Optional[str] = None,
        access_token: Optional[str] = None,
        timeout: int = 15,
    ) -> None:
        self.tenant_id = tenant_id
        self.client_id = client_id or DEFAULT_CLIENT_ID
        self.access_token = access_token
        self.timeout = timeout

        self.nodes: List[PrincipalNode] = []
        self.edges: List[IdentityEdge] = []
        self.findings: List[Finding] = []
        self.warnings: List[CollectionWarning] = []

        self._privileged_role_members: List[Dict[str, Any]] = []
        self._privileged_roles_loaded = False

    # ------------------------------------------------------------------ auth

    def authenticate(self, message_callback: Callable[[str], None] | None = None) -> str:
        """Acquire a token with the MSAL device code flow, keeping it in RAM only."""
        if self.access_token:
            return self.access_token

        app = msal.PublicClientApplication(
            self.client_id,
            authority=f"https://login.microsoftonline.com/{self.tenant_id}",
        )
        flow = app.initiate_device_flow(scopes=GRAPH_SCOPES)
        message = ""
        if isinstance(flow, dict):
            message = flow.get("message") or ""
        if message:
            if message_callback is not None:
                message_callback(message)
            else:
                print(message)

        result = app.acquire_token_by_device_flow(flow)
        token = result.get("access_token") if isinstance(result, dict) else None
        if not token:
            detail = ""
            if isinstance(result, dict):
                detail = result.get("error_description") or result.get("error") or ""
            raise PermissionError(f"Entra authentication did not return an access token. {detail}".strip())

        self.access_token = token
        return token

    # ----------------------------------------------------------------- graph

    def _url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        if not path.startswith("/"):
            path = "/" + path
        return GRAPH_BASE + path

    def _graph_get_all(self, url: str) -> List[Dict[str, Any]]:
        """Perform GET-only pagination across a Microsoft Graph collection."""
        token = self.access_token or self.authenticate()
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}

        items: List[Dict[str, Any]] = []
        next_url: Optional[str] = self._url(url)
        seen: Set[str] = set()

        while next_url and next_url not in seen:
            seen.add(next_url)
            response = requests.get(next_url, headers=headers, timeout=self.timeout)

            status = getattr(response, "status_code", 200)
            if isinstance(status, int):
                if status == 403:
                    body = ""
                    try:
                        body = str(response.json())
                    except Exception:
                        body = ""
                    raise GraphPermissionError(
                        next_url,
                        "Authorization_RequestDenied" + (f" ({body})" if body else ""),
                    )
                if status >= 400:
                    response.raise_for_status()

            try:
                payload = response.json()
            except Exception:
                payload = {}

            page_items: List[Any] = []
            next_link: Any = None
            if isinstance(payload, list):
                page_items = payload
            elif isinstance(payload, dict):
                page_items = _as_list(payload.get("value"))
                next_link = payload.get("@odata.nextLink")
            for item in page_items:
                if isinstance(item, dict):
                    items.append(item)

            next_url = next_link if isinstance(next_link, str) and next_link else None

        return items

    # --------------------------------------------------------------- helpers

    def _add_node(self, node: PrincipalNode) -> None:
        if not any(existing.id == node.id for existing in self.nodes):
            self.nodes.append(node)

    def _add_edge(self, edge: IdentityEdge) -> None:
        duplicate = any(
            e.source_id == edge.source_id
            and e.target_id == edge.target_id
            and e.relation == edge.relation
            for e in self.edges
        )
        if not duplicate:
            self.edges.append(edge)

    def _load_privileged_roles(self) -> List[Dict[str, Any]]:
        roles = self._graph_get_all(self._url("/directoryRoles?$expand=members"))
        self._privileged_roles_loaded = True
        for role in roles:
            role_name = role.get("displayName") or role.get("display_name") or ""
            if _norm(role_name) not in _PRIVILEGED_ROLE_LOOKUP:
                continue
            role_id = str(role.get("id") or role_name)
            members = _as_list(role.get("members"))
            for member in members:
                if not isinstance(member, dict):
                    continue
                self._privileged_role_members.append(
                    {"role_name": role_name, "role_id": role_id, "member": member}
                )
        return roles

    @staticmethod
    def _is_guest(member: Dict[str, Any]) -> bool:
        upn = str(member.get("userPrincipalName") or "")
        user_type = _norm(member.get("userType"))
        return user_type == "guest" or "#ext#" in upn.lower()

    @staticmethod
    def _member_id(member: Dict[str, Any]) -> str:
        return str(member.get("id") or member.get("userPrincipalName") or member.get("displayName") or "")

    @staticmethod
    def _member_name(member: Dict[str, Any]) -> str:
        return str(
            member.get("displayName")
            or member.get("userPrincipalName")
            or member.get("id")
            or "unknown"
        )

    def _is_third_party(self, service_principal: Dict[str, Any]) -> bool:
        app_id = _norm(service_principal.get("appId"))
        if app_id in MICROSOFT_FIRST_PARTY_APP_IDS:
            return False
        owner = service_principal.get("appOwnerOrganizationId")
        if owner and _norm(owner) == _norm(self.tenant_id):
            return False
        return True

    @staticmethod
    def _credential_is_expired_or_expiring(service_principal: Dict[str, Any]) -> bool:
        now = _dt.datetime.now(_dt.timezone.utc)
        soon = now + _dt.timedelta(days=30)
        for key in ("passwordCredentials", "keyCredentials"):
            for credential in _as_list(service_principal.get(key)):
                if not isinstance(credential, dict):
                    continue
                end = _parse_datetime(credential.get("endDateTime"))
                if end is not None and end <= soon:
                    return True
        return False

    @staticmethod
    def _is_stale(service_principal: Dict[str, Any]) -> bool:
        now = _dt.datetime.now(_dt.timezone.utc)
        cutoff = now - _dt.timedelta(days=90)
        activity = service_principal.get("signInActivity") or {}
        if isinstance(activity, dict):
            last = _parse_datetime(
                activity.get("lastSignInDateTime")
                or activity.get("lastSuccessfulSignInDateTime")
            )
            if last is not None:
                return last < cutoff
        created = _parse_datetime(service_principal.get("createdDateTime"))
        return created is not None and created < cutoff

    # --------------------------------------------------------------- collect

    def collect(self, progress_callback: Callable[[str], None] | None = None) -> ScanBundle:
        if not self.access_token:
            self.authenticate()

        checks = [
            (self.CHECK_LABELS["_check_privileged_roles_and_mfa"], self._check_privileged_roles_and_mfa),
            (self.CHECK_LABELS["_check_legacy_auth_conditional_access"], self._check_legacy_auth_conditional_access),
            (self.CHECK_LABELS["_check_stale_and_overprivileged_apps"], self._check_stale_and_overprivileged_apps),
            (self.CHECK_LABELS["_check_privileged_guests"], self._check_privileged_guests),
        ]

        for label, check in checks:
            if progress_callback is not None:
                progress_callback(label)
            try:
                check()
            except GraphPermissionError as exc:
                self.warnings.append(
                    CollectionWarning(check_name=label, source="entra", reason=str(exc))
                )
            except requests.RequestException as exc:
                self.warnings.append(
                    CollectionWarning(check_name=label, source="entra", reason=str(exc))
                )

        return ScanBundle(
            nodes=self.nodes,
            edges=self.edges,
            findings=self.findings,
            warnings=self.warnings,
            metadata={
                "source": "entra",
                "tenant_id": self.tenant_id,
                "client_id": self.client_id,
            },
        )

    # ---------------------------------------------------------------- checks

    def _check_privileged_roles_and_mfa(self) -> None:
        roles = self._load_privileged_roles()

        mfa_details: List[Dict[str, Any]] = []
        try:
            mfa_details = self._graph_get_all(
                self._url("/reports/authenticationMethods/userRegistrationDetails")
            )
        except GraphPermissionError as exc:
            self.warnings.append(
                CollectionWarning(
                    check_name=self.CHECK_LABELS["_check_privileged_roles_and_mfa"],
                    source="entra",
                    reason=str(exc),
                )
            )
        except requests.RequestException as exc:
            self.warnings.append(
                CollectionWarning(
                    check_name=self.CHECK_LABELS["_check_privileged_roles_and_mfa"],
                    source="entra",
                    reason=str(exc),
                )
            )

        methods_by_id: Dict[str, List[str]] = {}
        methods_by_upn: Dict[str, List[str]] = {}
        for detail in mfa_details:
            methods = [_norm(m) for m in _as_list(detail.get("methodsRegistered"))]
            detail_id = str(detail.get("id") or "")
            upn = _norm(detail.get("userPrincipalName"))
            if detail_id:
                methods_by_id[detail_id] = methods
            if upn:
                methods_by_upn[upn] = methods

        affected: List[str] = []
        affected_ids: Set[str] = set()
        global_admin_gap = False

        for role in roles:
            role_name = role.get("displayName") or role.get("display_name") or ""
            if _norm(role_name) not in _PRIVILEGED_ROLE_LOOKUP:
                continue
            role_id = str(role.get("id") or role_name)
            members = _as_list(role.get("members"))
            self._add_node(
                PrincipalNode(
                    id=role_id,
                    name=role_name,
                    principal_type="role",
                    source="entra",
                    is_privileged=True,
                    metadata={"member_count": len(members)},
                )
            )

            for member in members:
                if not isinstance(member, dict):
                    continue
                member_id = self._member_id(member)
                if not member_id:
                    continue
                member_name = self._member_name(member)
                upn = _norm(member.get("userPrincipalName"))
                methods = methods_by_id.get(member_id)
                if methods is None and upn:
                    methods = methods_by_upn.get(upn)
                if methods is None:
                    continue

                has_phishing_resistant = any(m in PHISHING_RESISTANT_METHODS for m in methods)
                uses_sms_or_voice = any(m in SMS_VOICE_METHODS for m in methods)
                if has_phishing_resistant and not uses_sms_or_voice:
                    continue

                if member_id not in affected_ids:
                    affected_ids.add(member_id)
                    affected.append(member_name)

                if _norm(role_name) == "global administrator" and not has_phishing_resistant:
                    global_admin_gap = True

                self._add_node(
                    PrincipalNode(
                        id=member_id,
                        name=member_name,
                        principal_type="user",
                        source="entra",
                        is_privileged=True,
                        metadata={
                            "role": role_name,
                            "methods_registered": methods,
                            "phishing_resistant_mfa": has_phishing_resistant,
                            "sms_or_voice": uses_sms_or_voice,
                            "guest": self._is_guest(member),
                        },
                    )
                )
                self._add_edge(
                    IdentityEdge(
                        source_id=member_id,
                        target_id=role_id,
                        relation="has_MFA_gap",
                        description=(
                            f"{member_name} holds {role_name} without phishing-resistant MFA"
                            + (" and relies on SMS/voice." if uses_sms_or_voice else ".")
                        ),
                    )
                )

        if affected:
            self.findings.append(
                Finding(
                    id="ENTRA-001",
                    title="Privileged Entra roles without phishing-resistant MFA",
                    severity=Severity.CRITICAL if global_admin_gap else Severity.HIGH,
                    source="entra",
                    affected_count=len(affected),
                    affected_entities=affected,
                    why_it_matters=(
                        "Privileged accounts protected only by passwords, SMS, or voice can be "
                        "phished or intercepted, giving an attacker full control of the tenant."
                    ),
                    how_to_fix=(
                        "Require phishing-resistant MFA (FIDO2, Windows Hello for Business, or "
                        "Microsoft Authenticator passwordless) for every privileged role, especially "
                        "Global Administrator."
                    ),
                )
            )

    def _check_legacy_auth_conditional_access(self) -> None:
        policies = self._graph_get_all(self._url("/identity/conditionalAccess/policies"))

        has_blocking_policy = False
        enabled_policy_names: List[str] = []
        for policy in policies:
            state = _norm(policy.get("state"))
            if state != "enabled":
                continue
            display_name = str(policy.get("displayName") or policy.get("name") or "Unnamed policy")
            enabled_policy_names.append(display_name)

            conditions = policy.get("conditions") or {}
            users = conditions.get("users") or {}
            include_users = {_norm(u) for u in _as_list(users.get("includeUsers"))}
            targets_all = bool(include_users & {"all", "all users"})

            client_apps = {_norm(a) for a in _as_list(conditions.get("clientAppTypes"))}
            targets_legacy = "exchangeactivesync" in client_apps and "other" in client_apps

            grant = policy.get("grantControls") or {}
            built_in = {_norm(c) for c in _as_list(grant.get("builtInControls"))}
            blocks = "block" in built_in

            if targets_all and targets_legacy and blocks:
                has_blocking_policy = True
                break

        if not has_blocking_policy:
            self.findings.append(
                Finding(
                    id="ENTRA-002",
                    title="Legacy authentication is not blocked by conditional access",
                    severity=Severity.CRITICAL,
                    source="entra",
                    affected_count=1,
                    affected_entities=["No enabled legacy-auth blocking policy"],
                    why_it_matters=(
                        "Legacy protocols such as IMAP, SMTP, and POP3 can bypass MFA, so a stolen "
                        "password alone may be enough for an attacker to read mail or move laterally."
                    ),
                    how_to_fix=(
                        "Create an enabled conditional access policy for All users that targets the "
                        "Exchange ActiveSync and Other client app types and blocks access."
                    ),
                )
            )

    def _check_stale_and_overprivileged_apps(self) -> None:
        service_principals = self._graph_get_all(self._url("/servicePrincipals"))
        grants = self._graph_get_all(self._url("/oauth2PermissionGrants"))

        sp_by_id: Dict[str, Dict[str, Any]] = {}
        graph_sp: Optional[Dict[str, Any]] = None
        for sp in service_principals:
            sp_id = str(sp.get("id") or "")
            if not sp_id:
                continue
            sp_by_id[sp_id] = sp
            if _norm(sp.get("appId")) == GRAPH_APP_ID:
                graph_sp = sp

        graph_role_names: Dict[str, str] = {}
        if graph_sp is not None:
            for app_role in _as_list(graph_sp.get("appRoles")):
                if not isinstance(app_role, dict):
                    continue
                role_id = str(app_role.get("id") or "")
                role_name = str(app_role.get("value") or app_role.get("displayName") or "")
                if role_id and role_name:
                    graph_role_names[role_id] = role_name

        risky: Dict[str, Dict[str, Any]] = {}

        def mark(sp: Dict[str, Any], perm: str) -> None:
            sp_id = str(sp.get("id") or sp.get("appId") or sp.get("displayName") or "")
            if not sp_id:
                return
            entry = risky.setdefault(
                sp_id,
                {"sp": sp, "permissions": set(), "stale": False, "credential": False},
            )
            entry["permissions"].add(HIGH_RISK_GRAPH_PERMISSIONS.get(_norm(perm), perm))

        for grant in grants:
            sp_id = str(grant.get("clientId") or "")
            sp = sp_by_id.get(sp_id)
            if sp is None or not self._is_third_party(sp):
                continue
            for scope in _as_list(grant.get("scope")):
                for token in str(scope).split():
                    if _norm(token) in HIGH_RISK_GRAPH_PERMISSIONS:
                        mark(sp, HIGH_RISK_GRAPH_PERMISSIONS[_norm(token)])

        # App role assignments are the application-permission equivalent of OAuth grants.
        for sp_id, sp in sp_by_id.items():
            if not self._is_third_party(sp):
                continue
            try:
                assignments = self._graph_get_all(
                    self._url(f"/servicePrincipals/{sp_id}/appRoleAssignments")
                )
            except (GraphPermissionError, requests.RequestException):
                assignments = []
            for assignment in assignments:
                if not isinstance(assignment, dict):
                    continue
                if _norm(assignment.get("resourceId")) != _norm(graph_sp.get("id") if graph_sp else ""):
                    continue
                perm = graph_role_names.get(str(assignment.get("appRoleId") or ""))
                if perm and _norm(perm) in HIGH_RISK_GRAPH_PERMISSIONS:
                    mark(sp, perm)

        # Service principals that are members of privileged directory roles.
        privileged_sp_ids: Set[str] = set()
        for item in self._privileged_role_members:
            member = item.get("member") or {}
            member_id = self._member_id(member)
            if member_id and member_id in sp_by_id:
                privileged_sp_ids.add(member_id)

        for sp_id, sp in sp_by_id.items():
            if sp_id not in risky and sp_id not in privileged_sp_ids:
                continue
            entry = risky.setdefault(
                sp_id,
                {"sp": sp, "permissions": set(), "stale": False, "credential": False},
            )
            entry["stale"] = self._is_stale(sp)
            entry["credential"] = self._credential_is_expired_or_expiring(sp)

        if not risky:
            return

        affected_names: List[str] = []
        critical = False
        for entry in risky.values():
            sp = entry["sp"]
            sp_id = str(sp.get("id") or sp.get("appId") or "")
            display_name = str(sp.get("displayName") or sp.get("appId") or sp_id or "unknown app")
            permissions = sorted(entry["permissions"])
            risky_third_party = self._is_third_party(sp)
            if risky_third_party and any(
                _norm(perm) in _CRITICAL_GRAPH_PERMISSIONS for perm in permissions
            ):
                critical = True

            affected_names.append(display_name)
            self._add_node(
                PrincipalNode(
                    id=sp_id or display_name,
                    name=display_name,
                    principal_type="service_principal",
                    source="entra",
                    is_privileged=True,
                    metadata={
                        "app_id": sp.get("appId"),
                        "permissions": permissions,
                        "stale": entry["stale"],
                        "expired_or_expiring_credentials": entry["credential"],
                        "third_party": risky_third_party,
                    },
                )
            )
            for perm in permissions:
                self._add_edge(
                    IdentityEdge(
                        source_id=sp_id or display_name,
                        target_id=perm,
                        relation="has_high_risk_permission",
                        description=f"{display_name} is consented to the high-risk Graph permission {perm}.",
                    )
                )
            if entry["stale"] or entry["credential"]:
                self._add_edge(
                    IdentityEdge(
                        source_id=sp_id or display_name,
                        target_id="Microsoft Graph",
                        relation="is_stale_or_expiring_app",
                        description=(
                            f"{display_name} holds privileged access with stale sign-in/creation "
                            "metadata or expired/expiring credentials."
                        ),
                    )
                )

        self.findings.append(
            Finding(
                id="ENTRA-003",
                title="Overprivileged or stale third-party applications",
                severity=Severity.CRITICAL if critical else Severity.HIGH,
                source="entra",
                affected_count=len(affected_names),
                affected_entities=affected_names,
                why_it_matters=(
                    "A third-party app with broad Graph permissions or stale credentials can read "
                    "mail, files, or directory data and may be hijacked without a user password."
                ),
                how_to_fix=(
                    "Remove unnecessary Graph permissions, prefer least-privilege scopes, and "
                    "rotate or delete expired app credentials."
                ),
            )
        )

    def _check_privileged_guests(self) -> None:
        if not self._privileged_roles_loaded:
            self._load_privileged_roles()

        guests: List[str] = []
        guest_ids: Set[str] = set()
        global_admin_guest = False

        for item in self._privileged_role_members:
            member = item.get("member") or {}
            if not self._is_guest(member):
                continue
            member_id = self._member_id(member)
            if not member_id or member_id in guest_ids:
                continue
            guest_ids.add(member_id)
            guest_name = self._member_name(member)
            guests.append(guest_name)
            role_name = str(item.get("role_name") or "")
            role_id = str(item.get("role_id") or role_name)
            if _norm(role_name) == "global administrator":
                global_admin_guest = True

            self._add_node(
                PrincipalNode(
                    id=member_id,
                    name=guest_name,
                    principal_type="user",
                    source="entra",
                    is_privileged=True,
                    metadata={
                        "guest": True,
                        "role": role_name,
                        "user_principal_name": member.get("userPrincipalName"),
                    },
                )
            )
            self._add_edge(
                IdentityEdge(
                    source_id=member_id,
                    target_id=role_id,
                    relation="guest_holds_privileged_role",
                    description=f"External guest {guest_name} holds the privileged role {role_name}.",
                )
            )

        if guests:
            self.findings.append(
                Finding(
                    id="ENTRA-004",
                    title="External guests holding privileged Entra roles",
                    severity=Severity.CRITICAL if global_admin_guest else Severity.HIGH,
                    source="entra",
                    affected_count=len(guests),
                    affected_entities=guests,
                    why_it_matters=(
                        "Guest accounts are controlled outside your organization, so a compromised "
                        "guest identity with a privileged role can take over your tenant."
                    ),
                    how_to_fix=(
                        "Remove privileged directory roles from external guest accounts and use "
                        "time-bound, least-privilege access instead."
                    ),
                )
            )
