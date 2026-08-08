"""XDR client contract tests for the Sangfor SDK signing implementation."""
from __future__ import annotations

import re
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "orchestrator"))
sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "orchestrator" / "app"))

from clients import xdr_client as xdrmod


def test_sdk_sign_builds_authorization_header_from_ak_sk():
    with patch.multiple(
        xdrmod,
        XDR_BASE_URL="http://xdr.test:8443",
        XDR_AK="test-ak",
        XDR_SK="test-sk",
    ):
        headers = xdrmod._sdk_sign(
            "POST",
            "/api/xdr/v1/alerts/list",
            body=b'{"page":1}',
        )

    assert headers["sdk-host"] == "xdr.test:8443"
    assert headers["sdk-content-type"] == "application/json"
    assert headers["Content-Type"] == "application/json"
    assert re.match(r"^\d{8}T\d{6}Z$", headers["sign-date"])
    assert "Access=test-ak" in headers["Authorization"]
    assert "SignedHeaders=sdk-content-type;sdk-host;sign-date" in headers["Authorization"]
    assert re.search(r"Signature=[0-9A-F]{64}$", headers["Authorization"])


def test_sdk_sign_without_credentials_uses_unsigned_json_request():
    with patch.multiple(xdrmod, XDR_AK="", XDR_SK=""):
        headers = xdrmod._sdk_sign("GET", "/health")

    assert headers == {"Content-Type": "application/json"}


def test_redact_headers_hides_authorization():
    headers = {
        "Authorization": "algorithm=HMAC-SHA256, Access=test-ak, Signature=secret",
        "Content-Type": "application/json",
    }

    redacted = xdrmod._redact_headers(headers)

    assert redacted["Authorization"] == "***REDACTED***"
    assert redacted["Content-Type"] == "application/json"


def test_xdr_client_error_preserves_status_and_body():
    err = xdrmod.XDRClientError("test", status_code=404, body='{"msg":"not found"}')

    assert str(err) == "test"
    assert err.status_code == 404
    assert err.body == '{"msg":"not found"}'


@pytest.mark.asyncio
async def test_get_alert_uses_list_contract_and_normalizes_items():
    alert = {"uuid": "alert-1", "name": "test alert", "severity": "high"}
    with patch.object(xdrmod, "_xdr_request", new_callable=AsyncMock) as request:
        request.return_value = {"data": {"items": [alert]}}

        result = await xdrmod.get_alert("alert-1")

    assert result == alert
    request.assert_awaited_once_with(
        "POST",
        "/api/xdr/v1/alerts/list",
        json_body={"uuIds": ["alert-1"], "page": 1, "page_size": 1},
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("call", "path", "item_key"),
    [
        (xdrmod.list_incidents, "/api/xdr/v1/incidents/list", "incidents"),
        (xdrmod.get_assets, "/api/xdr/v1/assets/list", "assets"),
        (xdrmod.match_whitelist, "/api/xdr/v1/whitelists/list", "matches"),
    ],
)
async def test_list_contracts_normalize_nested_items(call, path, item_key):
    item = {"uuid": f"{item_key}-1"}
    with patch.object(xdrmod, "_xdr_request", new_callable=AsyncMock) as request:
        request.return_value = {"data": {item_key: [item]}}

        result = await call({"page": 1})

    assert result == [item]
    request.assert_awaited_once_with("POST", path, json_body={"page": 1})


@pytest.mark.asyncio
async def test_proof_contracts_use_expected_resource_paths():
    with patch.object(xdrmod, "_xdr_request", new_callable=AsyncMock) as request:
        request.side_effect = [{"proof": "alert"}, {"proof": "incident"}]

        alert_proof = await xdrmod.get_alert_proof("alert-1")
        incident_proof = await xdrmod.get_incident_proof("incident-1")

    assert alert_proof == {"proof": "alert"}
    assert incident_proof == {"proof": "incident"}
    assert request.await_args_list[0].args == (
        "GET",
        "/api/xdr/v1/alerts/alert-1/proof",
    )
    assert request.await_args_list[1].args == (
        "GET",
        "/api/xdr/v1/incidents/incident-1/proof",
    )


@pytest.mark.asyncio
async def test_get_alert_propagates_list_authentication_error():
    with patch.object(xdrmod, "_xdr_request", new_callable=AsyncMock) as request:
        request.side_effect = xdrmod.XDRClientError("unauthorized", status_code=401)

        with pytest.raises(xdrmod.XDRClientError, match="unauthorized"):
            await xdrmod.get_alert("alert-1")


@pytest.mark.asyncio
async def test_health_check_reports_reachable_mock():
    response = AsyncMock()
    response.status_code = 200
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=response):
        assert await xdrmod.health_check() is True
