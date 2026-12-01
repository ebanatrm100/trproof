from __future__ import annotations

from unittest.mock import MagicMock, patch

import requests

from trproof.collectors import merge_scan_bundles
from trproof.collectors.entra import (
    DEFAULT_CLIENT_ID,
    GRAPH_SCOPES,
    EntraCollector,
)
from trproof.models import (
    CollectionWarning,
    Finding,
    IdentityEdge,
    PrincipalNode,
    ScanBundle,
    Severity,
)


class FakeResponse:
    def __init__(self, status_code: int = 200, payload=None) -> None:
        self.status_code = status_code
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


def _router(routes, calls):
    def fake_get(url, headers=None, timeout=None):
        calls.append({"url": url, "headers": headers, "timeout": timeout})
        for needle, response in routes.items():
            if needle in url:
                return response
        return FakeResponse(200, {"value": []})

    return fake_get


def _collector() -> EntraCollector:
    return EntraCollector(tenant_id="tenant-1", access_token="test-token")


def test_authenticate_uses_device_code_flow_and_read_only_scopes():
    with patch("msal.PublicClientApplication") as mock_pca:
        app = mock_pca.return_value
        app.initiate_device_flow.return_value = {
            "message": "Go to https://microsoft.com/devicelogin and enter ABCD",
            "user_code": "ABCD",
        }
        app.acquire_token_by_device_flow.return_value = {"access_token": "token-123"}

        messages = []
        collector = EntraCollector(tenant_id="tenant-1")
        token = collector.authenticate(messages.append)

        assert token == "token-123"
        assert collector.access_token == "token-123"
        assert messages and "devicelogin" in messages[0]

        mock_pca.assert_called_once_with(
            DEFAULT_CLIENT_ID,
            authority="https://login.microsoftonline.com/tenant-1",
        )
        assert app.initiate_device_flow.call_args.kwargs["scopes"] == GRAPH_SCOPES
        app.acquire_token_by_device_flow.assert_called_once()


def test_authenticate_raises_permission_error_without_token():
    with patch("msal.PublicClientApplication") as mock_pca:
        app = mock_pca.return_value
        app.initiate_device_flow.return_value = {"message": "code"}
        app.acquire_token_by_device_flow.return_value = {"error": "access_denied"}

        collector = EntraCollector(tenant_id="tenant-1")
        try:
            collector.authenticate(lambda _: None)
        except PermissionError:
            pass
        else:  # pragma: no cover - explicit failure path
            raise AssertionError("PermissionError was not raised")


def test_existing_access_token_skips_msal():
    collector = EntraCollector(tenant_id="tenant-1", access_token="already-here")
    with patch("msal.PublicClientApplication") as mock_pca:
        assert collector.authenticate() == "already-here"
        mock_pca.assert_not_called()


def test_graph_get_all_paginates_with_get_only():
    calls = []
    routes = {
        "page-one": FakeResponse(
            200,
            {
                "value": [{"id": "1"}],
                "@odata.nextLink": "https://graph.microsoft.com/v1.0/page-two",
            },
        ),
        "page-two": FakeResponse(200, {"value": [{"id": "2"}]}),
    }
    collector = _collector()

    with patch("requests.get", side_effect=_router(routes, calls)), patch(
        "requests.post"
    ) as mock_post, patch("requests.patch") as mock_patch, patch(
        "requests.delete"
    ) as mock_delete:
        result = collector._graph_get_all("https://graph.microsoft.com/v1.0/page-one")

    assert [item["id"] for item in result] == ["1", "2"]
    assert len(calls) == 2
    assert all(call["headers"]["Authorization"] == "Bearer test-token" for call in calls)
    mock_post.assert_not_called()
    mock_patch.assert_not_called()
    mock_delete.assert_not_called()


def test_global_admin_with_sms_only_mfa_emits_critical_finding():
    calls = []
    routes = {
        "directoryRoles": FakeResponse(
            200,
            {
                "value": [
                    {
                        "id": "role-global",
                        "displayName": "Global Administrator",
                        "members": [
                            {
                                "id": "user-alice",
                                "displayName": "Alice Admin",
                                "userPrincipalName": "alice@contoso.com",
                                "userType": "Member",
                            }
                        ],
                    }
                ]
            },
        ),
        "userRegistrationDetails": FakeResponse(
            200,
            {
                "value": [
                    {
                        "id": "user-alice",
                        "userPrincipalName": "alice@contoso.com",
                        "methodsRegistered": ["sms"],
                    }
                ]
            },
        ),
    }
    collector = _collector()

    with patch("requests.get", side_effect=_router(routes, calls)):
        bundle = collector.collect()

    finding = next(f for f in bundle.findings if f.id == "ENTRA-001")
    assert finding.severity == Severity.CRITICAL
    assert "Alice Admin" in finding.affected_entities
    assert any(edge.relation == "has_MFA_gap" for edge in bundle.edges)


def test_missing_legacy_auth_block_policy_emits_critical_finding():
    calls = []
    routes = {
        "conditionalAccess/policies": FakeResponse(
            200,
            {
                "value": [
                    {
                        "displayName": "MFA for some users",
                        "state": "enabled",
                        "conditions": {
                            "users": {"includeUsers": ["All"]},
                            "clientAppTypes": ["browser", "mobileAppsAndDesktopClients"],
                        },
                        "grantControls": {"builtInControls": ["mfa"]},
                    }
                ]
            },
        )
    }
    collector = _collector()

    with patch("requests.get", side_effect=_router(routes, calls)):
        bundle = collector.collect()

    finding = next(f for f in bundle.findings if f.id == "ENTRA-002")
    assert finding.severity == Severity.CRITICAL


def test_third_party_app_with_role_management_write_emits_critical_finding():
    calls = []
    routes = {
        "servicePrincipals/sp-1/appRoleAssignments": FakeResponse(200, {"value": []}),
        "servicePrincipals": FakeResponse(
            200,
            {
                "value": [
                    {
                        "id": "sp-1",
                        "appId": "app-third-party",
                        "displayName": "Contoso Sync",
                        "appOwnerOrganizationId": "other-tenant",
                    }
                ]
            },
        ),
        "oauth2PermissionGrants": FakeResponse(
            200,
            {
                "value": [
                    {
                        "id": "grant-1",
                        "clientId": "sp-1",
                        "resourceId": "graph-resource",
                        "scope": "RoleManagement.ReadWrite.Directory",
                    }
                ]
            },
        ),
    }
    collector = _collector()

    with patch("requests.get", side_effect=_router(routes, calls)):
        bundle = collector.collect()

    finding = next(f for f in bundle.findings if f.id == "ENTRA-003")
    assert finding.severity == Severity.CRITICAL
    assert "Contoso Sync" in finding.affected_entities
    assert any(edge.relation == "has_high_risk_permission" for edge in bundle.edges)


def test_guest_in_privileged_role_emits_high_finding():
    calls = []
    routes = {
        "directoryRoles": FakeResponse(
            200,
            {
                "value": [
                    {
                        "id": "role-pra",
                        "displayName": "Privileged Role Administrator",
                        "members": [
                            {
                                "id": "guest-1",
                                "displayName": "External Guest",
                                "userPrincipalName": "guest_contoso.com#EXT#@tenant.onmicrosoft.com",
                                "userType": "Guest",
                            }
                        ],
                    }
                ]
            },
        ),
        "userRegistrationDetails": FakeResponse(
            200,
            {
                "value": [
                    {
                        "id": "guest-1",
                        "userPrincipalName": "guest_contoso.com#EXT#@tenant.onmicrosoft.com",
                        "methodsRegistered": ["fido2"],
                    }
                ]
            },
        ),
    }
    collector = _collector()

    with patch("requests.get", side_effect=_router(routes, calls)):
        bundle = collector.collect()

    finding = next(f for f in bundle.findings if f.id == "ENTRA-004")
    assert finding.severity == Severity.HIGH
    assert "External Guest" in finding.affected_entities
    assert any(edge.relation == "guest_holds_privileged_role" for edge in bundle.edges)


def test_reports_403_produces_warning_without_crashing():
    calls = []
    routes = {
        "directoryRoles": FakeResponse(
            200,
            {
                "value": [
                    {
                        "id": "role-global",
                        "displayName": "Global Administrator",
                        "members": [
                            {
                                "id": "user-alice",
                                "displayName": "Alice Admin",
                                "userPrincipalName": "alice@contoso.com",
                            }
                        ],
                    }
                ]
            },
        ),
        "userRegistrationDetails": FakeResponse(
            403,
            {"error": {"code": "Authorization_RequestDenied"}},
        ),
    }
    collector = _collector()

    with patch("requests.get", side_effect=_router(routes, calls)):
        bundle = collector.collect()

    assert any(
        warning.source == "entra" and "userRegistrationDetails" in warning.reason
        for warning in bundle.warnings
    )
    assert isinstance(bundle, ScanBundle)


def test_merge_scan_bundles_deduplicates_nodes():
    node = PrincipalNode(
        id="same",
        name="Same Node",
        principal_type="user",
        source="ad",
    )
    ad_bundle = ScanBundle(
        nodes=[node],
        edges=[IdentityEdge(source_id="a", target_id="b", relation="r", description="d")],
        findings=[
            Finding(
                id="AD-001",
                title="AD",
                severity=Severity.HIGH,
                source="ad",
                affected_count=1,
                affected_entities=["a"],
                why_it_matters="why",
                how_to_fix="fix",
            )
        ],
        warnings=[CollectionWarning(check_name="c", source="ad", reason="r")],
        metadata={"ad": True},
    )
    entra_bundle = ScanBundle(
        nodes=[node],
        edges=[IdentityEdge(source_id="c", target_id="d", relation="r2", description="d2")],
        findings=[
            Finding(
                id="ENTRA-001",
                title="Entra",
                severity=Severity.CRITICAL,
                source="entra",
                affected_count=1,
                affected_entities=["c"],
                why_it_matters="why",
                how_to_fix="fix",
            )
        ],
        warnings=[CollectionWarning(check_name="c2", source="entra", reason="r2")],
        metadata={"entra": True},
    )

    merged = merge_scan_bundles(ad_bundle, entra_bundle)

    assert len(merged.nodes) == 1
    assert len(merged.edges) == 2
    assert len(merged.findings) == 2
    assert len(merged.warnings) == 2
    assert merged.metadata == {"ad": True, "entra": True}
