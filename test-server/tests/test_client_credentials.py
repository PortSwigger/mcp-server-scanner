from __future__ import annotations

from typing import Any

import httpx
import jwt
import pytest

from tests.conftest import ServerFactory
from tests.support import BASE_URL, McpSession, TestServer

RESOURCE = f"{BASE_URL}/mcp"


def _register_service_client(server: TestServer) -> dict[str, Any]:
    response = server.client.post("/register", json={"client_name": "ScanCheck service",
                                                     "grant_types": ["client_credentials"],
                                                     "token_endpoint_auth_method": "client_secret_basic"})
    assert response.status_code == 201, response.text
    return dict(response.json())


def _client_credentials(server: TestServer, client: dict[str, Any], **form: str) -> httpx.Response:
    return server.client.post("/token", data={"grant_type": "client_credentials", **form},
                              auth=(client["client_id"], client["client_secret"]))


def _claims(token: str) -> dict[str, Any]:
    return dict(jwt.decode(token, options={"verify_signature": False}))


def _initialize(server: TestServer, token: str) -> int:
    return McpSession(server.client, {"Authorization": f"Bearer {token}"}).initialize().status_code


def test_metadata_advertises_client_credentials(make_server: ServerFactory) -> None:
    metadata = make_server().client.get("/.well-known/oauth-authorization-server").json()
    assert "client_credentials" in metadata["grant_types_supported"]


def test_service_client_registers_without_redirect_uris(make_server: ServerFactory) -> None:
    client = _register_service_client(make_server())
    assert client["grant_types"] == ["client_credentials"]
    assert client["client_secret"]


def test_token_without_resource_is_not_for_this_server(make_server: ServerFactory) -> None:
    server = make_server()
    response = _client_credentials(server, _register_service_client(server))
    assert response.status_code == 200, response.text
    claims = _claims(response.json()["access_token"])
    assert "aud" not in claims
    assert claims["client_id"] == claims["sub"]


def test_token_for_this_resource_carries_its_audience(make_server: ServerFactory) -> None:
    server = make_server()
    response = _client_credentials(server, _register_service_client(server), resource=RESOURCE)
    assert _claims(response.json()["access_token"])["aud"] == RESOURCE


def test_wrong_secret_is_refused(make_server: ServerFactory) -> None:
    server = make_server()
    client = _register_service_client(server) | {"client_secret": "wrong"}
    assert _client_credentials(server, client).status_code == 401


def test_code_flow_client_cannot_use_client_credentials(make_server: ServerFactory) -> None:
    server = make_server()
    assert _client_credentials(server, {"client_id": "confidential-client",
                                        "client_secret": "confidential-secret"}).json()["error"] \
        == "unauthorized_client"


@pytest.mark.parametrize(("mode", "status"), [("vulnerable", 200), ("safe", 401)])
def test_server_accepts_another_clients_token_only_without_audience_checks(
        make_server: ServerFactory, mode: str, status: int) -> None:
    server = make_server(default_mode="safe", vulns={"unauthenticated_execution": "safe",
                                                     "jwt_wrong_audience": mode})
    token = _client_credentials(server, _register_service_client(server)).json()["access_token"]
    assert _initialize(server, token) == status


def test_without_client_credentials_the_grant_is_neither_advertised_registered_nor_issued(
        make_server: ServerFactory) -> None:
    server = make_server(client_credentials=False)
    metadata = server.client.get("/.well-known/oauth-authorization-server").json()
    assert "client_credentials" not in metadata["grant_types_supported"]
    refused = server.client.post("/register", json={"client_name": "ScanCheck service",
                                                    "grant_types": ["client_credentials"],
                                                    "token_endpoint_auth_method": "client_secret_basic"})
    assert refused.status_code == 400
    assert refused.json()["error"] == "invalid_client_metadata"
    code_client = server.client.post("/register", json={"client_name": "ScanCheck code client",
                                                        "redirect_uris": ["http://127.0.0.1:49151/cb"]})
    assert code_client.status_code == 201


def test_client_credentials_switch_reads_off_from_the_environment() -> None:
    from mcp_test_server.settings import ServerSettings, settings_from_environment

    settings = ServerSettings.from_mapping(settings_from_environment({"MCP_TEST_CLIENT_CREDENTIALS": "off"}))
    assert settings.client_credentials is False
