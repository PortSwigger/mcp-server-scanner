from __future__ import annotations

import time

import pytest

from tests.conftest import ServerFactory
from tests.oauth_support import MCP_RESOURCE, OAuthClient, confidential, service_client, service_token


def test_metadata_advertises_the_introspection_endpoint(make_server: ServerFactory) -> None:
    metadata = make_server().client.get("/.well-known/oauth-authorization-server").json()
    assert metadata["introspection_endpoint"] == "http://testserver/introspect"


@pytest.mark.parametrize("token_format", ["jwt", "opaque"])
def test_a_live_access_token_is_active_with_its_claims(make_server: ServerFactory, token_format: str) -> None:
    client = OAuthClient(make_server(consent="auto", token_format=token_format))
    response = client.introspect(client.tokens()["access_token"], token_type_hint="access_token")
    assert response.status_code == 200, response.text
    described = response.json()
    expiry = described.pop("exp")
    assert expiry > time.time()
    assert described == {"active": True, "aud": MCP_RESOURCE, "client_id": "public-client",
                         "scope": "mcp:tools", "sub": "test-user", "iss": "http://testserver",
                         "token_type": "Bearer"}


@pytest.mark.parametrize("token_format", ["jwt", "opaque"])
def test_a_token_without_audience_is_described_without_aud(make_server: ServerFactory, token_format: str) -> None:
    server = make_server(token_format=token_format)
    service = service_client(server)
    described = service.introspect(service_token(service)).json()
    assert described["active"] is True
    assert "aud" not in described


@pytest.mark.parametrize("token_format", ["jwt", "opaque"])
def test_a_revoked_access_token_is_inactive(make_server: ServerFactory, token_format: str) -> None:
    client = OAuthClient(make_server(consent="auto", token_format=token_format))
    access_token = client.tokens()["access_token"]
    client.revoke(access_token)
    assert client.introspect(access_token).json() == {"active": False}


def test_unknown_refresh_and_expired_tokens_are_inactive(make_server: ServerFactory) -> None:
    server = make_server(consent="auto")
    client = OAuthClient(server)
    expired = server.token(claims={"exp": int(time.time()) - 60})
    for token in ("never-issued", client.tokens()["refresh_token"], expired):
        assert client.introspect(token).json() == {"active": False}


def test_a_confidential_caller_authenticates_by_basic_or_form(make_server: ServerFactory) -> None:
    server = make_server(consent="auto")
    access_token = OAuthClient(server).tokens()["access_token"]
    assert confidential(server).introspect(access_token).json()["active"] is True
    posted = server.client.post("/introspect", data={"token": access_token, "client_id": "confidential-client",
                                                     "client_secret": "confidential-secret"})
    assert posted.json()["active"] is True


@pytest.mark.parametrize(("client_id", "secret"), [("nobody", None), ("confidential-client", None),
                                                    ("confidential-client", "wrong")])
def test_an_unauthenticated_caller_is_refused(make_server: ServerFactory, client_id: str,
                                              secret: str | None) -> None:
    response = OAuthClient(make_server(), client_id, secret).introspect("never-issued")
    assert response.status_code == 401
    assert response.json()["error"] == "invalid_client"


def test_a_caller_with_no_client_at_all_is_refused(make_server: ServerFactory) -> None:
    response = make_server().client.post("/introspect", data={"token": "never-issued"})
    assert response.status_code == 401
