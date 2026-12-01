from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from ldap3.core.exceptions import LDAPInsufficientAccessRightsResult

from trproof.collectors.ad import ADCollector
from trproof.models import ScanBundle


class _Attr:
    def __init__(self, value):
        self.value = value


class LdapEntry:
    def __init__(self, **attrs):
        self._attrs = attrs
        for key, val in attrs.items():
            setattr(self, key, _Attr(val))
        self.entry_dn = attrs.get("dn", attrs.get("distinguishedName", ""))

    def __getitem__(self, key):
        return getattr(self, key, None)


def _make_conn(entries=None):
    conn = MagicMock()
    conn.entries = list(entries or [])
    conn.server.info.other = {"defaultNamingContext": "DC=corp,DC=local"}
    return conn


def test_connect_uses_read_only_true():
    with patch("trproof.collectors.ad.Server") as mock_server, patch("trproof.collectors.ad.Connection") as mock_conn_cls:
        mock_conn = MagicMock()
        mock_conn_cls.return_value = mock_conn
        mock_conn.server.info.other = {"defaultNamingContext": "DC=corp,DC=local"}

        collector = ADCollector(
            server="dc01.corp.local",
            username="audit-reader",
            password="secret",
            port=636,
            use_ssl=True,
            base_dn="DC=corp,DC=local",
        )
        conn = collector.connect()
        assert conn is mock_conn
        kwargs = mock_conn_cls.call_args.kwargs
        assert kwargs.get("read_only") is True
        assert kwargs.get("auto_bind") is True


def test_partial_access_resilience():
    with patch("trproof.collectors.ad.Server"), patch("trproof.collectors.ad.Connection") as mock_conn_cls:
        mock_conn = _make_conn([])
        mock_conn_cls.return_value = mock_conn

        collector = ADCollector(
            server="dc01.corp.local",
            username="u",
            password="p",
            base_dn="DC=corp,DC=local",
        )

        def boom(conn):
            raise LDAPInsufficientAccessRightsResult("no access")

        collector._check_kerberos_delegation = boom  # type: ignore

        bundle = collector.collect()
        assert isinstance(bundle, ScanBundle)
        assert len(bundle.warnings) == 1
        assert bundle.warnings[0].source == "ad"
        assert "delegation" in bundle.warnings[0].check_name.lower() or "kerberos" in bundle.warnings[0].check_name.lower()


def test_tier0_check_emits_finding():
    collector = ADCollector(server="dc", username="u", password="p", base_dn="DC=corp,DC=local")
    conn = _make_conn()

    group_entry = LdapEntry(distinguishedName="CN=Domain Admins,CN=Users,DC=corp,DC=local", member=["CN=alice,DC=corp,DC=local"])
    user_entry = LdapEntry(sAMAccountName="alice", distinguishedName="CN=alice,DC=corp,DC=local")

    def fake_search(conn_arg, search_filter, attributes, search_base=None):
        if "objectClass=group" in search_filter:
            return [group_entry]
        if "memberOf:1.2.840" in search_filter:
            return [user_entry]
        if search_filter.startswith("(distinguishedName="):
            return [group_entry]
        return []

    collector._search = fake_search  # type: ignore
    collector._check_tier0_admins(conn)
    ids = [f.id for f in collector.findings]
    assert "AD-001" in ids


def test_stale_admincount_check():
    collector = ADCollector(server="dc", username="u", password="p", base_dn="DC=corp,DC=local")
    conn = _make_conn()
    old_ts = (116444736000000000) + (100 * 86400 * 10000000)  # ~100 days ago? actually epoch low; ensure stale
    # Use a timestamp far in the past
    old_filetime = 116444736000000000 + int((1700000000 - 90 * 86400) * 10000000)
    entry = LdapEntry(sAMAccountName="svc-old", lastLogonTimestamp=old_filetime, userAccountControl=0x10000, objectClass=["top", "person", "organizationalPerson", "user"], distinguishedName="CN=svc-old,DC=corp,DC=local")
    collector._search = lambda conn, f, attrs, search_base=None: [entry]  # type: ignore
    collector._check_stale_or_nonexpiring_admincount(conn)
    ids = [f.id for f in collector.findings]
    assert "AD-002" in ids


def test_kerberoastable_check():
    collector = ADCollector(server="dc", username="u", password="p", base_dn="DC=corp,DC=local")
    conn = _make_conn()
    entry = LdapEntry(sAMAccountName="svc-sql", servicePrincipalName=["MSSQLSvc/db:1433"], adminCount=1, userAccountControl=512, objectClass=["user"], distinguishedName="CN=svc-sql,DC=corp,DC=local")
    collector._search = lambda conn, f, attrs, search_base=None: [entry]  # type: ignore
    collector._check_kerberoastable_accounts(conn)
    ids = [f.id for f in collector.findings]
    assert "AD-003" in ids
    assert any(e.relation == "is_kerberoastable_with_admin_equiv" for e in collector.edges)


def test_asrep_roastable_check():
    collector = ADCollector(server="dc", username="u", password="p", base_dn="DC=corp,DC=local")
    conn = _make_conn()
    entry = LdapEntry(sAMAccountName="legacy", userAccountControl=4194304, adminCount=0, objectClass=["user"], distinguishedName="CN=legacy,DC=corp,DC=local")
    collector._search = lambda conn, f, attrs, search_base=None: [entry]  # type: ignore
    collector._check_asrep_roastable_accounts(conn)
    ids = [f.id for f in collector.findings]
    assert "AD-004" in ids


def test_kerberos_delegation_check():
    collector = ADCollector(server="dc", username="u", password="p", base_dn="DC=corp,DC=local")
    conn = _make_conn()
    uac_unconstrained = 0x80000
    entry = LdapEntry(sAMAccountName="web01$", userAccountControl=uac_unconstrained, objectClass=["computer"], distinguishedName="CN=web01,DC=corp,DC=local")
    # Only return for unconstrained filter; others empty
    def fake_search(conn_arg, f, attrs, search_base=None):
        if "524288" in f:
            return [entry]
        return []
    collector._search = fake_search  # type: ignore
    collector._check_kerberos_delegation(conn)
    ids = [f.id for f in collector.findings]
    assert "AD-005" in ids


def test_local_admin_sprawl_check():
    collector = ADCollector(server="dc", username="u", password="p", base_dn="DC=corp,DC=local")
    conn = _make_conn()
    collector._direct_da_count = 6
    # operator group nested
    group_entry = LdapEntry(cn="HelpDesk", member=["CN=Domain Admins,CN=Users,DC=corp,DC=local"], distinguishedName="CN=HelpDesk,DC=corp,DC=local")
    collector._search = lambda conn, f, attrs, search_base=None: [group_entry] if "objectClass=group" in f else []  # type: ignore
    collector._check_local_admin_sprawl_proxies(conn)
    ids = [f.id for f in collector.findings]
    assert "AD-006" in ids


def test_password_hygiene_checks():
    collector = ADCollector(server="dc", username="u", password="p", base_dn="DC=corp,DC=local")
    conn = _make_conn()

    # non-expiring
    e1 = LdapEntry(sAMAccountName="user1", userAccountControl=0x10000, objectClass=["user"], distinguishedName="CN=user1,DC=corp,DC=local")
    # disabled privileged
    e2 = LdapEntry(sAMAccountName="disabledadmin", userAccountControl=0x2, adminCount=1, memberOf=[], objectClass=["user"], distinguishedName="CN=disabledadmin,DC=corp,DC=local")
    # pre-win2k group with Everyone
    e3 = LdapEntry(cn="Pre-Windows 2000 Compatible Access", member=["CN=Everyone,CN=WellKnown Security Principals,DC=corp,DC=local"], distinguishedName="CN=Pre-Windows 2000 Compatible Access,CN=Builtin,DC=corp,DC=local")

    def fake_search(conn_arg, f, attrs, search_base=None):
        if "65536" in f:
            return [e1]
        if "803:=2" in f or "userAccountControl:1.2.840.113556.1.4.803:=2" in f:
            return [e2]
        if "Pre-Windows" in f or "532-554" in f or "554" in f:
            return [e3]
        return []

    collector._search = fake_search  # type: ignore
    collector._check_password_and_compat_hygiene(conn)
    ids = [f.id for f in collector.findings]
    assert "AD-007A" in ids
    assert "AD-007B" in ids
    assert "AD-007C" in ids


def test_collect_returns_scanbundle():
    with patch("trproof.collectors.ad.Server"), patch("trproof.collectors.ad.Connection") as mock_conn_cls:
        mock_conn = _make_conn([])
        mock_conn_cls.return_value = mock_conn
        collector = ADCollector(server="dc", username="u", password="p", base_dn="DC=corp,DC=local")
        # make all checks no-ops
        for m in ["_check_tier0_admins", "_check_stale_or_nonexpiring_admincount", "_check_kerberoastable_accounts",
                  "_check_asrep_roastable_accounts", "_check_kerberos_delegation", "_check_local_admin_sprawl_proxies",
                  "_check_password_and_compat_hygiene"]:
            setattr(collector, m, lambda conn: None)
        bundle = collector.collect()
        assert isinstance(bundle, ScanBundle)
