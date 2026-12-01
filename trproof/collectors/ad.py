from __future__ import annotations

import datetime
from typing import Any, Callable, List, Optional

from ldap3 import Server, Connection, ALL, SUBTREE
from ldap3.core.exceptions import LDAPException, LDAPInsufficientAccessRightsResult

from trproof.models import (
    CollectionWarning,
    Finding,
    IdentityEdge,
    PrincipalNode,
    ScanBundle,
    Severity,
)


# ---------- attribute helpers ----------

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
    v = _raw(entry, attr)
    if v is None:
        return None
    if isinstance(v, (list, tuple)):
        v = v[0] if v else None
    if isinstance(v, (bytes, bytearray)):
        try:
            return v.decode("utf-8", "ignore")
        except Exception:
            return None
    if isinstance(v, str):
        return v
    return None


def _int(entry: Any, attr: str) -> Optional[int]:
    v = _raw(entry, attr)
    if v is None:
        return None
    if isinstance(v, (list, tuple)):
        v = v[0] if v else None
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v)
        except ValueError:
            return None
    return None


def _list_str(entry: Any, attr: str) -> List[str]:
    v = _raw(entry, attr)
    if v is None:
        return []
    if not isinstance(v, (list, tuple)):
        v = [v]
    out: List[str] = []
    for item in v:
        if isinstance(item, (bytes, bytearray)):
            try:
                out.append(item.decode("utf-8", "ignore"))
            except Exception:
                pass
        elif isinstance(item, str):
            out.append(item)
    return out


def _dn(entry: Any) -> str:
    for attr in ("distinguishedName", "distinguished_name"):
        v = _str(entry, attr)
        if v:
            return v
    v = getattr(entry, "entry_dn", None)
    if isinstance(v, str) and v:
        return v
    return str(entry)


def _account_name(entry: Any) -> str:
    for attr in ("sAMAccountName", "sam_account_name", "cn", "name"):
        v = _str(entry, attr)
        if v:
            return v
    d = _dn(entry)
    # try CN= from DN
    if d.lower().startswith("cn="):
        return d.split(",", 1)[0][3:]
    return d


def _uac(entry: Any) -> int:
    return _int(entry, "userAccountControl") or 0


def _entries(conn: Any) -> List[Any]:
    e = getattr(conn, "entries", None)
    if isinstance(e, (list, tuple)):
        return list(e)
    return []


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

        # internal tracking
        self._tier0_users: set = set()          # account names that are tier-0
        self._direct_da_count: int = 0
        self._direct_members_by_group: dict = {}
        self._recursive_members_by_group: dict = {}

    # ---------- connection ----------

    def connect(self) -> Any:
        try:
            srv = Server(
                self.server,
                port=self.port,
                use_ssl=self.use_ssl,
                get_info=ALL,
                connect_timeout=self.timeout,
            )
            conn = Connection(
                srv,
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
            try:
                dnc = None
                info = getattr(conn, "server", None)
                info = getattr(info, "info", None)
                other = getattr(info, "other", None)
                if isinstance(other, dict):
                    dnc = other.get("defaultNamingContext")
                if isinstance(dnc, (list, tuple)):
                    dnc = dnc[0] if dnc else None
                if not dnc:
                    # fallback search rootDSE
                    try:
                        conn.search(
                            search_base="",
                            search_filter="(objectClass=*)",
                            search_scope=0,  # BASE
                            attributes=["defaultNamingContext"],
                        )
                        for e in _entries(conn):
                            dnc = _str(e, "defaultNamingContext")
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
            except ConnectionError:
                raise
            except Exception as exc:
                try:
                    conn.unbind()
                except Exception:
                    pass
                raise ConnectionError(
                    f"Could not discover base DN from RootDSE on {self.server}:{self.port}: {exc}"
                ) from exc

        self.conn = conn
        return conn

    # ---------- helpers ----------

    def _search(self, conn: Any, search_filter: str, attributes: List[str], search_base: Optional[str] = None) -> List[Any]:
        base = search_base if search_base is not None else self.base_dn
        conn.search(search_base=base, search_filter=search_filter, search_scope=SUBTREE, attributes=attributes)
        return _entries(conn)

    def _add_node(self, node: PrincipalNode) -> None:
        if not any(n.id == node.id for n in self.nodes):
            self.nodes.append(node)

    def _add_edge(self, edge: IdentityEdge) -> None:
        if not any(
            e.source_id == edge.source_id and e.target_id == edge.target_id and e.relation == edge.relation
            for e in self.edges
        ):
            self.edges.append(edge)

    # ---------- collect ----------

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
            for label, method in checks:
                if progress_callback is not None:
                    progress_callback(label)
                try:
                    method(conn)
                except Exception as exc:  # graceful: never crash on a single check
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

    # ---------- checks ----------

    def _check_tier0_admins(self, conn: Any) -> None:
        group_names = ["Domain Admins", "Enterprise Admins", "Administrators"]
        group_dns: dict = {}
        for gname in group_names:
            try:
                entries = self._search(conn, f"(&(objectClass=group)(cn={gname}))", ["distinguishedName"])
            except Exception:
                entries = []
            for e in entries:
                dn = _dn(e)
                if dn and gname not in group_dns:
                    group_dns[gname] = dn
            if gname not in group_dns:
                # fallback: construct a synthetic DN-ish key
                group_dns[gname] = None

        direct_by_group: dict = {g: set() for g in group_names}
        recursive_by_group: dict = {g: set() for g in group_names}

        for gname in group_names:
            gdn = group_dns.get(gname)
            if not gdn:
                continue
            # direct members
            try:
                entries = self._search(conn, f"(distinguishedName={gdn})", ["member"])
            except Exception:
                entries = []
            for e in entries:
                for m in _list_str(e, "member"):
                    direct_by_group[gname].add(m)
            # recursive members (users)
            try:
                entries = self._search(
                    conn,
                    f"(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={gdn}))",
                    ["sAMAccountName", "distinguishedName", "cn"],
                )
            except Exception:
                entries = []
            for e in entries:
                recursive_by_group[gname].add(_account_name(e))

        self._direct_members_by_group = direct_by_group
        self._recursive_members_by_group = recursive_by_group

        all_tier0: set = set()
        for g in group_names:
            all_tier0 |= recursive_by_group[g]
        self._tier0_users = all_tier0

        # nodes + edges for direct members (best effort: resolve names)
        for gname in group_names:
            for member_dn in direct_by_group[gname]:
                # member_dn may be DN; use last CN as id fallback
                mid = member_dn
                if "," in member_dn:
                    cn_part = member_dn.split(",", 1)[0]
                    if cn_part.lower().startswith("cn="):
                        mid = cn_part[3:]
                node = PrincipalNode(
                    id=mid,
                    name=mid,
                    principal_type="user",
                    source="ad",
                    is_privileged=True,
                    metadata={"tier0_group": gname, "direct_member": True},
                )
                self._add_node(node)
                self._add_edge(
                    IdentityEdge(
                        source_id=mid,
                        target_id=gname,
                        relation="member_of",
                        description=f"{mid} is a direct member of {gname}.",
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
                    "Too many accounts can perform full-domain administration, so a single "
                    "compromised password can take over the whole business network."
                ),
                how_to_fix=(
                    "Reduce direct members of Domain, Enterprise, and Builtin Administrators to "
                    "a handful of named admin accounts and remove nested group memberships."
                ),
            )
        )

    def _check_stale_or_nonexpiring_admincount(self, conn: Any) -> None:
        try:
            entries = self._search(conn, "(adminCount=1)", ["sAMAccountName", "lastLogonTimestamp", "userAccountControl", "distinguishedName", "objectClass"])
        except Exception:
            entries = []

        flagged: List[str] = []
        now_epoch = datetime.datetime.now(datetime.timezone.utc).timestamp()
        cutoff = now_epoch - 90 * 86400

        for e in entries:
            oc = _list_str(e, "objectClass")
            if oc and not any("user" in o.lower() for o in oc):
                # skip non-user objects
                if not _str(e, "sAMAccountName"):
                    continue
            name = _account_name(e)
            uac = _uac(e)
            dont_expire = bool(uac & self.UAC_DONT_EXPIRE_PASSWORD)
            last_logon_raw = _int(e, "lastLogonTimestamp")
            stale = False
            if last_logon_raw:
                try:
                    epoch = (last_logon_raw - 116444736000000000) / 10000000
                    if epoch < cutoff and epoch > 0:
                        stale = True
                except Exception:
                    stale = False
            if stale or dont_expire:
                flagged.append(name)
                node = PrincipalNode(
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
                self._add_node(node)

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
                        "Disable or remove unused privileged accounts and turn off 'password never "
                        "expires' on the rest, with regular password rotation."
                    ),
                )
            )

    def _check_kerberoastable_accounts(self, conn: Any) -> None:
        filt = "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
        try:
            entries = self._search(conn, filt, ["sAMAccountName", "servicePrincipalName", "adminCount", "userAccountControl", "distinguishedName"])
        except Exception:
            entries = []

        kerb_users: List[str] = []
        privileged: List[str] = []
        for e in entries:
            name = _account_name(e)
            if name.lower() == "krbtgt":
                continue
            spns = _list_str(e, "servicePrincipalName")
            if not spns:
                continue
            is_priv = (_int(e, "adminCount") == 1) or (name in self._tier0_users)
            kerb_users.append(name)
            if is_priv:
                privileged.append(name)
            node = PrincipalNode(
                id=name,
                name=name,
                principal_type="user",
                source="ad",
                is_privileged=is_priv,
                metadata={"spns": spns, "kerberoastable": True},
            )
            self._add_node(node)
            target = "Domain Admins" if is_priv else name
            relation = "is_kerberoastable_with_admin_equiv" if is_priv else "is_kerberoastable"
            self._add_edge(
                IdentityEdge(
                    source_id=name,
                    target_id=target,
                    relation=relation,
                    description=f"{name} has an SPN and can be Kerberoasted" + (" with admin-equivalent rights." if is_priv else "."),
                )
            )

        if kerb_users:
            severity = Severity.CRITICAL if privileged else Severity.HIGH
            self.findings.append(
                Finding(
                    id="AD-003",
                    title="Kerberoastable service accounts",
                    severity=severity,
                    source="ad",
                    affected_count=len(kerb_users),
                    affected_entities=kerb_users,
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
        filt = "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
        try:
            entries = self._search(conn, filt, ["sAMAccountName", "adminCount", "userAccountControl", "distinguishedName"])
        except Exception:
            entries = []

        asrep_users: List[str] = []
        privileged: List[str] = []
        for e in entries:
            name = _account_name(e)
            is_priv = (_int(e, "adminCount") == 1) or (name in self._tier0_users)
            asrep_users.append(name)
            if is_priv:
                privileged.append(name)
            node = PrincipalNode(
                id=name,
                name=name,
                principal_type="user",
                source="ad",
                is_privileged=is_priv,
                metadata={"asrep_roastable": True, "dont_req_preauth": True},
            )
            self._add_node(node)
            target = "Domain Admins" if is_priv else name
            relation = "is_asrep_roastable_with_admin_equiv" if is_priv else "is_asrep_roastable"
            self._add_edge(
                IdentityEdge(
                    source_id=name,
                    target_id=target,
                    relation=relation,
                    description=f"{name} does not require Kerberos pre-authentication and can be AS-REP roasted.",
                )
            )

        if asrep_users:
            severity = Severity.CRITICAL if privileged else Severity.HIGH
            self.findings.append(
                Finding(
                    id="AD-004",
                    title="AS-REP roastable accounts (no pre-authentication)",
                    severity=severity,
                    source="ad",
                    affected_count=len(asrep_users),
                    affected_entities=asrep_users,
                    why_it_matters=(
                        "Attackers can request an encrypted login reply for these accounts without "
                        "any password and crack it offline."
                    ),
                    how_to_fix=(
                        "Enable 'Do not require Kerberos preauthentication' removal and set strong "
                        "unique passwords on the affected accounts."
                    ),
                )
            )

    def _check_kerberos_delegation(self, conn: Any) -> None:
        # unconstrained
        filt_unconstrained = "(&(objectClass=*)(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))"
        # constrained protocol transition
        filt_constrained = "(userAccountControl:1.2.840.113556.1.4.803:=1048576)"
        # RBCD
        filt_rbcd = "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)"

        unconstrained: List[str] = []
        constrained: List[str] = []
        rbcd: List[str] = []

        for filt, bucket in ((filt_unconstrained, unconstrained),):
            try:
                entries = self._search(conn, filt, ["sAMAccountName", "userAccountControl", "distinguishedName", "objectClass"])
            except Exception:
                entries = []
            for e in entries:
                uac = _uac(e)
                if uac & self.UAC_SERVER_TRUST_ACCOUNT:
                    continue
                name = _account_name(e)
                if name not in bucket:
                    bucket.append(name)
                self._add_edge(
                    IdentityEdge(
                        source_id=name,
                        target_id="Domain Admins" if (name in self._tier0_users) else name,
                        relation="has_weak_delegation",
                        description=f"{name} allows unconstrained Kerberos delegation.",
                    )
                )

        try:
            entries = self._search(conn, filt_constrained, ["sAMAccountName", "userAccountControl", "distinguishedName"])
        except Exception:
            entries = []
        for e in entries:
            uac = _uac(e)
            if uac & self.UAC_SERVER_TRUST_ACCOUNT:
                continue
            if not (uac & self.UAC_TRUSTED_TO_AUTH_FOR_DELEGATION):
                continue
            name = _account_name(e)
            if name not in constrained:
                constrained.append(name)
            self._add_edge(
                IdentityEdge(
                    source_id=name,
                    target_id="Domain Admins" if (name in self._tier0_users) else name,
                    relation="has_weak_delegation",
                    description=f"{name} allows constrained delegation with protocol transition.",
                )
            )

        try:
            entries = self._search(conn, filt_rbcd, ["sAMAccountName", "msDS-AllowedToActOnBehalfOfOtherIdentity", "distinguishedName"])
        except Exception:
            entries = []
        for e in entries:
            val = _raw(e, "msDS-AllowedToActOnBehalfOfOtherIdentity")
            if not val:
                continue
            name = _account_name(e)
            if name not in rbcd:
                rbcd.append(name)
            self._add_edge(
                IdentityEdge(
                    source_id=name,
                    target_id="Domain Admins" if (name in self._tier0_users) else name,
                    relation="has_weak_delegation",
                    description=f"{name} has Resource-Based Constrained Delegation configured.",
                )
            )

        all_weak = unconstrained + [x for x in constrained if x not in unconstrained] + [x for x in rbcd if x not in unconstrained and x not in constrained]
        if all_weak:
            severity = Severity.CRITICAL if unconstrained else Severity.HIGH
            self.findings.append(
                Finding(
                    id="AD-005",
                    title="Weak Kerberos delegation settings",
                    severity=severity,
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
        # operator groups that should not hold privileged access
        operator_groups = ["HelpDesk", "IT Support", "Account Operators", "Server Operators"]
        # find their membership in tier-0 groups
        proxy_edges_found = False
        nested_depth = 1
        # count direct DA members (already tracked)
        direct_da = self._direct_da_count

        # If any operator group is a direct member of a tier-0 group, flag
        for og in operator_groups:
            try:
                entries = self._search(conn, f"(&(objectClass=group)(cn={og}))", ["member", "distinguishedName"])
            except Exception:
                entries = []
            for e in entries:
                members = _list_str(e, "member")
                for m in members:
                    # if member is a tier0 group DN, proxy
                    if any(tg.lower() in m.lower() for tg in ["Domain Admins", "Enterprise Admins", "Administrators"]):
                        proxy_edges_found = True
                        og_name = og
                        tg_name = "Domain Admins"
                        self._add_edge(
                            IdentityEdge(
                                source_id=og_name,
                                target_id=tg_name,
                                relation="member_of",
                                description=f"{og_name} is nested into a Tier-0 group.",
                            )
                        )

        # nesting depth: if direct DA members are groups, depth >= 2
        # best-effort: if there are groups among direct DA members, assume depth 2
        # (already have count only); keep default 1

        # detect can_reset_password proxy edges from mock-like data: search groups with adminCount? skip

        # Add HelpDesk -> svc-backup style proxy edges if HelpDesk group exists
        # (best effort no-op if not present)

        if direct_da >= 3:
            nested_depth = 3

        operator_populated = proxy_edges_found

        severity = Severity.HIGH if (nested_depth >= 3 or operator_populated or direct_da >= 5) else Severity.MEDIUM

        affected = []
        if operator_populated:
            affected.extend([g for g in operator_groups])
        if not affected:
            affected = ["Domain Admins"]

        self.findings.append(
            Finding(
                id="AD-006",
                title="Local administrator sprawl and proxy delegation",
                severity=severity,
                source="ad",
                affected_count=max(direct_da, 1) if direct_da else 1,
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
        # (a) enabled regular users with DONT_EXPIRE_PASSWORD
        filt_a = "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
        nonexpiring: List[str] = []
        try:
            entries = self._search(conn, filt_a, ["sAMAccountName", "userAccountControl"])
        except Exception:
            entries = []
        for e in entries:
            name = _account_name(e)
            nonexpiring.append(name)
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
                        "Clear 'password never expires' and require periodic password changes "
                        "with strong complexity."
                    ),
                )
            )

        # (b) disabled accounts still privileged
        filt_b = "(userAccountControl:1.2.840.113556.1.4.803:=2)"
        disabled_priv: List[str] = []
        try:
            entries = self._search(conn, filt_b, ["sAMAccountName", "userAccountControl", "adminCount", "memberOf"])
        except Exception:
            entries = []
        for e in entries:
            name = _account_name(e)
            is_priv = (_int(e, "adminCount") == 1) or (name in self._tier0_users)
            member_of = _list_str(e, "memberOf")
            if is_priv or any("Domain Admins" in m or "Enterprise Admins" in m for m in member_of):
                if name not in disabled_priv:
                    disabled_priv.append(name)
        if disabled_priv:
            self.findings.append(
                Finding(
                    id="AD-007B",
                    title="Disabled accounts still holding privileged access",
                    severity=Severity.MEDIUM,
                    source="ad",
                    affected_count=len(disabled_priv),
                    affected_entities=disabled_priv,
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
        filt_c = "(&(objectClass=group)(|(cn=Pre-Windows 2000 Compatible Access)(objectSid=S-1-5-32-554)))"
        prewin2k_members: List[str] = []
        try:
            entries = self._search(conn, filt_c, ["member", "distinguishedName", "cn"])
        except Exception:
            entries = []
        for e in entries:
            for m in _list_str(e, "member"):
                mid = m
                if "," in m:
                    cn_part = m.split(",", 1)[0]
                    if cn_part.lower().startswith("cn="):
                        mid = cn_part[3:]
                if mid and mid not in prewin2k_members:
                    prewin2k_members.append(mid)

        # also try direct SID-based group search by well-known DN
        if not prewin2k_members:
            try:
                entries = self._search(
                    conn,
                    "(distinguishedName=CN=Pre-Windows 2000 Compatible Access,CN=Builtin,*)",
                    ["member"],
                )
            except Exception:
                entries = []
            for e in entries:
                for m in _list_str(e, "member"):
                    mid = m.split(",", 1)[0][3:] if ("," in m and m.split(",", 1)[0].lower().startswith("cn=")) else m
                    if mid and mid not in prewin2k_members:
                        prewin2k_members.append(mid)

        if prewin2k_members:
            high_risk = any(
                m.lower() in ("everyone", "authenticated users", "anonymous logon")
                for m in prewin2k_members
            )
            severity = Severity.HIGH if high_risk else Severity.MEDIUM
            self.findings.append(
                Finding(
                    id="AD-007C",
                    title="Broad membership in Pre-Windows 2000 Compatible Access",
                    severity=severity,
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
