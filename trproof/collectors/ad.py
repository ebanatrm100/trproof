from __future__ import annotations

import datetime
from typing import Any, Callable, List, Optional

from ldap3 import ALL, Connection, Server, SUBTREE

from trproof.models import (
    CollectionWarning,
    Finding,
    IdentityEdge,
    PrincipalNode,
    ScanBundle,
    Severity,
)


# ---------------------------------------------------------------------------
# LDAP attribute helpers
# ---------------------------------------------------------------------------

def _raw(entry: Any, attr: str) -> Any:
    obj = getattr(entry, attr, None)
    if obj is None and hasattr(entry, "__getitem__"):
        try:
            obj = entry[attr]
        except Exception:
            obj = None
    if obj is None:
        return None
    if hasattr(obj, "value"):
        try:
            obj = obj.value
        except Exception:
            pass
    if isinstance(obj, (list, tuple)):
        return list(obj)
    return obj


def _str(entry: Any, attr: str) -> Optional[str]:
    value = _raw(entry, attr)
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    if isinstance(value, (bytes, bytearray)):
        try:
            return value.decode("utf-8", "ignore")
        except Exception:
            return None
    return value if isinstance(value, str) else None


def _int(entry: Any, attr: str) -> Optional[int]:
    value = _raw(entry, attr)
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def _list_str(entry: Any, attr: str) -> List[str]:
    value = _raw(entry, attr)
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        value = [value]
    result: List[str] = []
    for item in value:
        if isinstance(item, (bytes, bytearray)):
            try:
                result.append(item.decode("utf-8", "ignore"))
            except Exception:
                pass
        elif isinstance(item, str):
            result.append(item)
    return result


def _dn(entry: Any) -> str:
    for attr in ("distinguishedName", "distinguished_name"):
        value = _str(entry, attr)
        if value:
            return value
    entry_dn = getattr(entry, "entry_dn", None)
    if isinstance(entry_dn, str) and entry_dn:
        return entry_dn
    return str(entry)


def _account_name(entry: Any) -> str:
    for attr in ("sAMAccountName", "sam_account_name", "cn", "name"):
        value = _str(entry, attr)
        if value:
            return value
    dn = _dn(entry)
    first = dn.split(",", 1)[0]
    if first.lower().startswith("cn="):
        return first[3:]
    return dn


def _uac(entry: Any) -> int:
    return _int(entry, "userAccountControl") or 0


def _entries(conn: Any) -> List[Any]:
    entries = getattr(conn, "entries", None)
    if isinstance(entries, (list, tuple)):
        return list(entries)
    return []


def _name_from_member_dn(member_dn: str) -> str:
    first = member_dn.split(",", 1)[0]
    if first.lower().startswith("cn="):
        return first[3:]
    return member_dn


# ---------------------------------------------------------------------------
# Collector
# ---------------------------------------------------------------------------

class ADCollector:
    """Read-only Active Directory collector (Phase 2)."""

    UAC_ACCOUNTDISABLE = 0x0002
    UAC_DONT_EXPIRE_PASSWORD = 0x10000
    UAC_TRUSTED_FOR_DELEGATION = 0x80000
    UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x100000
    UAC_DONT_REQ_PREAUTH = 0x400000
    UAC_SERVER_TRUST_ACCOUNT = 0x2000

    CHECK_LABELS = {
        "_check_tier0_admins": "Tier-0 administrators (_check_tier0_admins)",
        "_check_stale_or_nonexpiring_admincount": "Stale/non-expiring adminCount accounts (_check_stale_or_nonexpiring_admincount)",
        "_check_kerberoastable_accounts": "Kerberoastable accounts (_check_kerberoastable_accounts)",
        "_check_asrep_roastable_accounts": "AS-REP roastable accounts (_check_asrep_roastable_accounts)",
        "_check_kerberos_delegation": "Kerberos delegation (_check_kerberos_delegation)",
        "_check_local_admin_sprawl_proxies": "Local admin sprawl proxies (_check_local_admin_sprawl_proxies)",
        "_check_password_and_compat_hygiene": "Password and compatibility hygiene (_check_password_and_compat_hygiene)",
    }

    def __init__(
        self,
        server: str,
        username: str,
        password: str,
        port: int = 636,
        use_ssl: bool = True,
        base_dn: Optional[str] = None,
        timeout: int = 10,
    ) -> None:
        self.server = server
        self.username = username
        self.password = password
        self.port = port
        self.use_ssl = use_ssl
        self.base_dn = base_dn
        self.timeout = timeout

        self.conn: Optional[Any] = None
        self.nodes: List[PrincipalNode] = []
        self.edges: List[IdentityEdge] = []
        self.findings: List[Finding] = []
        self.warnings: List[CollectionWarning] = []

        self._tier0_users: set = set()
        self._direct_da_count: int = 0

    # ---------------------------------------------------------------- connect

    def connect(self) -> Any:
        try:
            server = Server(
                self.server,
                port=self.port,
                use_ssl=self.use_ssl,
                get_info=ALL,
                connect_timeout=self.timeout,
            )
            conn = Connection(
                server,
                user=self.username,
                password=self.password,
                auto_bind=True,
                read_only=True,
                receive_timeout=self.timeout,
            )
        except Exception as exc:
            raise ConnectionError(
                f"Failed to connect/bind to LDAP server {self.server}:{self.port}: {exc}"
            ) from exc

        if self.base_dn is None:
            dnc = None
            try:
                server_info = getattr(conn, "server", None)
                info = getattr(server_info, "info", None)
                other = getattr(info, "other", None)
                if isinstance(other, dict):
                    dnc = other.get("defaultNamingContext")
                if not dnc:
                    naming_contexts = getattr(info, "naming_contexts", None)
                    if isinstance(naming_contexts, (list, tuple)) and naming_contexts:
                        dnc = naming_contexts[0]
                if isinstance(dnc, (list, tuple)):
                    dnc = dnc[0] if dnc else None
            except Exception:
                dnc = None

            if not dnc:
                try:
                    conn.search(
                        search_base="",
                        search_filter="(objectClass=*)",
                        search_scope=0,  # BASE
                        attributes=["defaultNamingContext"],
                    )
                    for entry in _entries(conn):
                        dnc = _str(entry, "defaultNamingContext")
                        if dnc:
                            break
                except Exception:
                    dnc = None

            if not dnc:
                try:
                    conn.unbind()
                except Exception:
                    pass
                raise ConnectionError(
                    f"Could not discover base DN from RootDSE on {self.server}:{self.port}."
                )
            self.base_dn = dnc

        self.conn = conn
        return conn

    # ---------------------------------------------------------------- helpers

    def _search(
        self,
        conn: Any,
        search_filter: str,
        attributes: List[str],
        search_base: Optional[str] = None,
    ) -> List[Any]:
        base = search_base if search_base is not None else self.base_dn
        conn.search(
            search_base=base,
            search_filter=search_filter,
            search_scope=SUBTREE,
            attributes=attributes,
        )
        return _entries(conn)

    def _add_node(self, node: PrincipalNode) -> None:
        if not any(existing.id == node.id for existing in self.nodes):
            self.nodes.append(node)

    def _add_edge(self, edge: IdentityEdge) -> None:
        duplicate = any(
            existing.source_id == edge.source_id
            and existing.target_id == edge.target_id
            and existing.relation == edge.relation
            for existing in self.edges
        )
        if not duplicate:
            self.edges.append(edge)

    # ---------------------------------------------------------------- collect

    def collect(self, progress_callback: Callable[[str], None] | None = None) -> ScanBundle:
        conn = None
        checks = [
            (self.CHECK_LABELS["_check_tier0_admins"], self._check_tier0_admins),
            (self.CHECK_LABELS["_check_stale_or_nonexpiring_admincount"], self._check_stale_or_nonexpiring_admincount),
            (self.CHECK_LABELS["_check_kerberoastable_accounts"], self._check_kerberoastable_accounts),
            (self.CHECK_LABELS["_check_asrep_roastable_accounts"], self._check_asrep_roastable_accounts),
            (self.CHECK_LABELS["_check_kerberos_delegation"], self._check_kerberos_delegation),
            (self.CHECK_LABELS["_check_local_admin_sprawl_proxies"], self._check_local_admin_sprawl_proxies),
            (self.CHECK_LABELS["_check_password_and_compat_hygiene"], self._check_password_and_compat_hygiene),
        ]
        try:
            conn = self.connect()
            for label, check in checks:
                if progress_callback is not None:
                    progress_callback(label)
                try:
                    check(conn)
                except Exception as exc:  # never crash on a single failed check
                    self.warnings.append(
                        CollectionWarning(check_name=label, source="ad", reason=str(exc))
                    )
        finally:
            if conn is not None:
                try:
                    conn.unbind()
                except Exception:
                    pass
            self.conn = None

        return ScanBundle(
            nodes=self.nodes,
            edges=self.edges,
            findings=self.findings,
            warnings=self.warnings,
            metadata={
                "source": "ad",
                "server": self.server,
                "base_dn": self.base_dn,
            },
        )

    # ---------------------------------------------------------------- checks

    def _check_tier0_admins(self, conn: Any) -> None:
        group_names = ["Domain Admins", "Enterprise Admins", "Administrators"]
        group_dns: dict = {}
        for gname in group_names:
            entries = self._search(conn, f"(&(objectClass=group)(cn={gname}))", ["distinguishedName"])
            for entry in entries:
                dn = _dn(entry)
                if dn and gname not in group_dns:
                    group_dns[gname] = dn

        direct_by_group: dict = {g: set() for g in group_names}
        recursive_by_group: dict = {g: set() for g in group_names}

        for gname in group_names:
            group_dn = group_dns.get(gname)
            if not group_dn:
                continue
            entries = self._search(conn, f"(distinguishedName={group_dn})", ["member"])
            for entry in entries:
                for member in _list_str(entry, "member"):
                    direct_by_group[gname].add(member)

            entries = self._search(
                conn,
                f"(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={group_dn}))",
                ["sAMAccountName", "distinguishedName", "cn"],
            )
            for entry in entries:
                recursive_by_group[gname].add(_account_name(entry))

        all_tier0: set = set()
        for gname in group_names:
            all_tier0 |= recursive_by_group[gname]
        self._tier0_users = all_tier0

        for gname in group_names:
            for member_dn in direct_by_group[gname]:
                member_name = _name_from_member_dn(member_dn)
                node = PrincipalNode(
                    id=member_name,
                    name=member_name,
                    principal_type="user",
                    source="ad",
                    is_privileged=True,
                    metadata={"tier0_group": gname, "direct_member": True},
                )
                self._add_node(node)
                self._add_edge(
                    IdentityEdge(
                        source_id=member_name,
                        target_id=gname,
                        relation="member_of",
                        description=f"{member_name} is a direct member of {gname}.",
                    )
                )

        direct_da_count = len(direct_by_group.get("Domain Admins", set()))
        self._direct_da_count = direct_da_count
        total_tier0 = len(all_tier0)

        if direct_da_count > 5 or total_tier0 > 10:
            severity = Severity.HIGH
        elif total_tier0 > 5:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW

        self.findings.append(
            Finding(
                id="AD-001",
                title="Excessive Tier-0 (Domain/Enterprise/Builtin Admins) membership",
                severity=severity,
                source="ad",
                affected_count=total_tier0,
                affected_entities=sorted(all_tier0),
                why_it_matters=(
                    "Too many accounts can perform full-domain administration, so one stolen "
                    "password can compromise the whole business network."
                ),
                how_to_fix=(
                    "Keep only a few named admin accounts in Domain, Enterprise, and Builtin "
                    "Administrators and remove nested group memberships."
                ),
            )
        )

    def _check_stale_or_nonexpiring_admincount(self, conn: Any) -> None:
        entries = self._search(
            conn,
            "(adminCount=1)",
            ["sAMAccountName", "lastLogonTimestamp", "userAccountControl", "distinguishedName", "objectClass"],
        )

        flagged: List[str] = []
        now_epoch = datetime.datetime.now(datetime.timezone.utc).timestamp()
        cutoff = now_epoch - 90 * 86400

        for entry in entries:
            object_classes = _list_str(entry, "objectClass")
            if object_classes and not any("user" in oc.lower() for oc in object_classes):
                if not _str(entry, "sAMAccountName"):
                    continue
            name = _account_name(entry)
            uac = _uac(entry)
            dont_expire = bool(uac & self.UAC_DONT_EXPIRE_PASSWORD)
            last_logon_raw = _int(entry, "lastLogonTimestamp")
            stale = False
            if last_logon_raw:
                try:
                    epoch = (last_logon_raw - 116444736000000000) / 10000000
                    stale = 0 < epoch < cutoff
                except Exception:
                    stale = False
            if stale or dont_expire:
                flagged.append(name)
                self._add_node(
                    PrincipalNode(
                        id=name,
                        name=name,
                        principal_type="user",
                        source="ad",
                        is_privileged=True,
                        metadata={
                            "admin_count": 1,
                            "stale_logon": stale,
                            "password_never_expires": dont_expire,
                        },
                    )
                )

        if flagged:
            self.findings.append(
                Finding(
                    id="AD-002",
                    title="Stale or non-expiring privileged (adminCount=1) accounts",
                    severity=Severity.HIGH,
                    source="ad",
                    affected_count=len(flagged),
                    affected_entities=flagged,
                    why_it_matters=(
                        "Privileged accounts that never expire or have not logged in for months "
                        "give attackers a long-lived, unnoticed way into your network."
                    ),
                    how_to_fix=(
                        "Disable unused privileged accounts and turn off 'password never expires' "
                        "on the rest, with regular password rotation."
                    ),
                )
            )

    def _check_kerberoastable_accounts(self, conn: Any) -> None:
        search_filter = (
            "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)"
            "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
        )
        entries = self._search(
            conn,
            search_filter,
            ["sAMAccountName", "servicePrincipalName", "adminCount", "userAccountControl", "distinguishedName"],
        )

        kerberoastable: List[str] = []
        privileged: List[str] = []
        for entry in entries:
            name = _account_name(entry)
            if name.lower() == "krbtgt":
                continue
            spns = _list_str(entry, "servicePrincipalName")
            if not spns:
                continue
            is_privileged = (_int(entry, "adminCount") == 1) or (name in self._tier0_users)
            kerberoastable.append(name)
            if is_privileged:
                privileged.append(name)
            self._add_node(
                PrincipalNode(
                    id=name,
                    name=name,
                    principal_type="user",
                    source="ad",
                    is_privileged=is_privileged,
                    metadata={"spns": spns, "kerberoastable": True},
                )
            )
            target = "Domain Admins" if is_privileged else name
            relation = "is_kerberoastable_with_admin_equiv" if is_privileged else "is_kerberoastable"
            self._add_edge(
                IdentityEdge(
                    source_id=name,
                    target_id=target,
                    relation=relation,
                    description=f"{name} has an SPN and can be Kerberoasted"
                    + (" with admin-equivalent rights." if is_privileged else "."),
                )
            )

        if kerberoastable:
            self.findings.append(
                Finding(
                    id="AD-003",
                    title="Kerberoastable service accounts",
                    severity=Severity.CRITICAL if privileged else Severity.HIGH,
                    source="ad",
                    affected_count=len(kerberoastable),
                    affected_entities=kerberoastable,
                    why_it_matters=(
                        "Any logged-in user can request an offline-crackable ticket for these "
                        "accounts, and privileged ones hand over the whole domain."
                    ),
                    how_to_fix=(
                        "Remove unnecessary SPNs, move services to group managed service accounts "
                        "(gMSA), and rotate passwords on the rest."
                    ),
                )
            )

    def _check_asrep_roastable_accounts(self, conn: Any) -> None:
        search_filter = (
            "(&(objectCategory=person)(objectClass=user)"
            "(userAccountControl:1.2.840.113556.1.4.803:=4194304)"
            "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
        )
        entries = self._search(
            conn,
            search_filter,
            ["sAMAccountName", "adminCount", "userAccountControl", "distinguishedName"],
        )

        asrep: List[str] = []
        privileged: List[str] = []
        for entry in entries:
            name = _account_name(entry)
            is_privileged = (_int(entry, "adminCount") == 1) or (name in self._tier0_users)
            asrep.append(name)
            if is_privileged:
                privileged.append(name)
            self._add_node(
                PrincipalNode(
                    id=name,
                    name=name,
                    principal_type="user",
                    source="ad",
                    is_privileged=is_privileged,
                    metadata={"asrep_roastable": True, "dont_req_preauth": True},
                )
            )
            target = "Domain Admins" if is_privileged else name
            relation = "is_asrep_roastable_with_admin_equiv" if is_privileged else "is_asrep_roastable"
            self._add_edge(
                IdentityEdge(
                    source_id=name,
                    target_id=target,
                    relation=relation,
                    description=(
                        f"{name} does not require Kerberos pre-authentication and can be AS-REP roasted."
                    ),
                )
            )

        if asrep:
            self.findings.append(
                Finding(
                    id="AD-004",
                    title="AS-REP roastable accounts (no pre-authentication)",
                    severity=Severity.CRITICAL if privileged else Severity.HIGH,
                    source="ad",
                    affected_count=len(asrep),
                    affected_entities=asrep,
                    why_it_matters=(
                        "Attackers can request an encrypted login reply for these accounts without "
                        "any password and crack it offline."
                    ),
                    how_to_fix=(
                        "Clear the 'Do not require Kerberos preauthentication' flag and set strong "
                        "unique passwords on the affected accounts."
                    ),
                )
            )

    def _check_kerberos_delegation(self, conn: Any) -> None:
        unconstrained_filter = (
            "(&(objectClass=*)(userAccountControl:1.2.840.113556.1.4.803:=524288)"
            "(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))"
        )
        constrained_filter = "(userAccountControl:1.2.840.113556.1.4.803:=1048576)"
        rbcd_filter = "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)"

        unconstrained: List[str] = []
        constrained: List[str] = []
        rbcd: List[str] = []

        entries = self._search(
            conn,
            unconstrained_filter,
            ["sAMAccountName", "userAccountControl", "distinguishedName", "objectClass"],
        )
        for entry in entries:
            if _uac(entry) & self.UAC_SERVER_TRUST_ACCOUNT:
                continue
            name = _account_name(entry)
            if name not in unconstrained:
                unconstrained.append(name)
            self._add_edge(
                IdentityEdge(
                    source_id=name,
                    target_id="Domain Admins" if name in self._tier0_users else name,
                    relation="has_weak_delegation",
                    description=f"{name} allows unconstrained Kerberos delegation.",
                )
            )

        entries = self._search(
            conn,
            constrained_filter,
            ["sAMAccountName", "userAccountControl", "distinguishedName"],
        )
        for entry in entries:
            uac = _uac(entry)
            if uac & self.UAC_SERVER_TRUST_ACCOUNT:
                continue
            if not (uac & self.UAC_TRUSTED_TO_AUTH_FOR_DELEGATION):
                continue
            name = _account_name(entry)
            if name not in constrained:
                constrained.append(name)
            self._add_edge(
                IdentityEdge(
                    source_id=name,
                    target_id="Domain Admins" if name in self._tier0_users else name,
                    relation="has_weak_delegation",
                    description=f"{name} allows constrained delegation with protocol transition.",
                )
            )

        entries = self._search(
            conn,
            rbcd_filter,
            ["sAMAccountName", "msDS-AllowedToActOnBehalfOfOtherIdentity", "distinguishedName"],
        )
        for entry in entries:
            if not _raw(entry, "msDS-AllowedToActOnBehalfOfOtherIdentity"):
                continue
            name = _account_name(entry)
            if name not in rbcd:
                rbcd.append(name)
            self._add_edge(
                IdentityEdge(
                    source_id=name,
                    target_id="Domain Admins" if name in self._tier0_users else name,
                    relation="has_weak_delegation",
                    description=f"{name} has Resource-Based Constrained Delegation configured.",
                )
            )

        all_weak = unconstrained + [x for x in constrained if x not in unconstrained]
        all_weak += [x for x in rbcd if x not in all_weak]
        if all_weak:
            self.findings.append(
                Finding(
                    id="AD-005",
                    title="Weak Kerberos delegation settings",
                    severity=Severity.CRITICAL if unconstrained else Severity.HIGH,
                    source="ad",
                    affected_count=len(all_weak),
                    affected_entities=all_weak,
                    why_it_matters=(
                        "Delegation settings let a compromised service impersonate any user, "
                        "including administrators, to other services."
                    ),
                    how_to_fix=(
                        "Disable unconstrained delegation, prefer constrained delegation to specific "
                        "services, and review RBCD permissions regularly."
                    ),
                )
            )

    def _check_local_admin_sprawl_proxies(self, conn: Any) -> None:
        operator_groups = ["HelpDesk", "IT Support", "Account Operators", "Server Operators"]
        proxy_found = False
        affected_groups: List[str] = []

        for operator_name in operator_groups:
            entries = self._search(
                conn,
                f"(&(objectClass=group)(cn={operator_name}))",
                ["member", "distinguishedName"],
            )
            for entry in entries:
                for member in _list_str(entry, "member"):
                    member_lower = member.lower()
                    privileged_target = next(
                        (target for target in ("Domain Admins", "Enterprise Admins", "Administrators")
                         if target.lower() in member_lower),
                        None,
                    )
                    if privileged_target:
                        proxy_found = True
                        affected_groups.append(operator_name)
                        self._add_edge(
                            IdentityEdge(
                                source_id=operator_name,
                                target_id=privileged_target,
                                relation="member_of",
                                description=f"{operator_name} is nested into {privileged_target}.",
                            )
                        )

        direct_da = self._direct_da_count
        nesting_depth = 3 if direct_da >= 3 else (2 if direct_da else 1)
        severity = Severity.HIGH if (nesting_depth >= 3 or proxy_found or direct_da >= 5) else Severity.MEDIUM

        affected = affected_groups or (["Domain Admins"] if direct_da else ["No direct Domain Admins members"])
        self.findings.append(
            Finding(
                id="AD-006",
                title="Local administrator sprawl and proxy delegation",
                severity=severity,
                source="ad",
                affected_count=direct_da if direct_da else len(affected_groups),
                affected_entities=affected,
                why_it_matters=(
                    "Help-desk or operator groups that can reset or join privileged accounts let "
                    "a normal support login snowball into full domain control."
                ),
                how_to_fix=(
                    "Tier administration so support groups cannot reset or modify privileged "
                    "accounts, and flatten nested group memberships."
                ),
            )
        )

    def _check_password_and_compat_hygiene(self, conn: Any) -> None:
        # (a) Enabled users with DONT_EXPIRE_PASSWORD
        entries = self._search(
            conn,
            "(&(objectCategory=person)(objectClass=user)"
            "(userAccountControl:1.2.840.113556.1.4.803:=65536)"
            "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
            ["sAMAccountName", "userAccountControl"],
        )
        nonexpiring = [_account_name(entry) for entry in entries]
        if nonexpiring:
            self.findings.append(
                Finding(
                    id="AD-007A",
                    title="Enabled accounts with 'password never expires'",
                    severity=Severity.MEDIUM,
                    source="ad",
                    affected_count=len(nonexpiring),
                    affected_entities=nonexpiring,
                    why_it_matters=(
                        "Accounts whose passwords never expire give attackers an unlimited window "
                        "to guess or reuse a stolen password."
                    ),
                    how_to_fix=(
                        "Clear 'password never expires' and require periodic password changes with "
                        "strong complexity."
                    ),
                )
            )

        # (b) Disabled accounts that are still privileged
        entries = self._search(
            conn,
            "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))",
            ["sAMAccountName", "userAccountControl", "adminCount", "memberOf"],
        )
        disabled_privileged: List[str] = []
        for entry in entries:
            name = _account_name(entry)
            is_privileged = (_int(entry, "adminCount") == 1) or (name in self._tier0_users)
            member_of = _list_str(entry, "memberOf")
            if is_privileged or any(
                ("Domain Admins" in m or "Enterprise Admins" in m) for m in member_of
            ):
                if name not in disabled_privileged:
                    disabled_privileged.append(name)
        if disabled_privileged:
            self.findings.append(
                Finding(
                    id="AD-007B",
                    title="Disabled accounts still holding privileged access",
                    severity=Severity.MEDIUM,
                    source="ad",
                    affected_count=len(disabled_privileged),
                    affected_entities=disabled_privileged,
                    why_it_matters=(
                        "Disabled but still-privileged accounts can be re-enabled or misused and "
                        "keep unnecessary admin rights in the directory."
                    ),
                    how_to_fix=(
                        "Remove privileged group memberships and adminCount from disabled accounts."
                    ),
                )
            )

        # (c) Pre-Windows 2000 Compatible Access
        entries = self._search(
            conn,
            "(&(objectClass=group)(|(cn=Pre-Windows 2000 Compatible Access)(objectSid=S-1-5-32-554)))",
            ["member", "distinguishedName", "cn"],
        )
        prewin2k_members: List[str] = []
        for entry in entries:
            for member in _list_str(entry, "member"):
                member_name = _name_from_member_dn(member)
                if member_name and member_name not in prewin2k_members:
                    prewin2k_members.append(member_name)

        if not prewin2k_members:
            entries = self._search(
                conn,
                "(distinguishedName=CN=Pre-Windows 2000 Compatible Access,CN=Builtin,*)",
                ["member"],
            )
            for entry in entries:
                for member in _list_str(entry, "member"):
                    member_name = _name_from_member_dn(member)
                    if member_name and member_name not in prewin2k_members:
                        prewin2k_members.append(member_name)

        if prewin2k_members:
            high_risk = any(
                member.lower() in ("everyone", "authenticated users", "anonymous logon")
                for member in prewin2k_members
            )
            self.findings.append(
                Finding(
                    id="AD-007C",
                    title="Broad membership in Pre-Windows 2000 Compatible Access",
                    severity=Severity.HIGH if high_risk else Severity.MEDIUM,
                    source="ad",
                    affected_count=len(prewin2k_members),
                    affected_entities=prewin2k_members,
                    why_it_matters=(
                        "This legacy group can expose account details to everyone or all logged-in "
                        "users, weakening privacy and access controls."
                    ),
                    how_to_fix=(
                        "Remove Everyone/Authenticated Users from Pre-Windows 2000 Compatible "
                        "Access and grant only the specific legacy apps that need it."
                    ),
                )
            )
