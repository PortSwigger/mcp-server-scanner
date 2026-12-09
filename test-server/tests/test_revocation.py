from __future__ import annotations

from tests.conftest import ServerFactory
from tests.oauth_support import STRICT_AUDIENCE, OAuthClient, confidential, mcp_status


def test_metadata_advertises_the_revocation_endpoint(make_server: ServerFactory) -> None:
    metadata = make_server().client.get("/.well-known/oauth-authorization-server").json()
    assert metadata["revocation_endpoint"] == "http://testserver/revoke"


def test_a_revoked_access_token_is_refused_but_its_grants_refresh_token_still_works(
        make_server: ServerFactory) -> None:
    server = make_server(consent="auto", **STRICT_AUDIENCE)
    client = OAuthClient(server)
    tokens = client.tokens()
    assert mcp_status(server, tokens["access_token"]) == 200
    assert client.revoke(tokens["access_token"], token_type_hint="access_token").status_code == 200
    assert mcp_status(server, tokens["access_token"]) == 401
    assert mcp_status(server, client.refreshed(tokens["refresh_token"])["access_token"]) == 200


def test_a_revoked_refresh_token_is_invalid_but_its_access_token_still_works(make_server: ServerFactory) -> None:
    server = make_server(consent="auto", **STRICT_AUDIENCE)
    client = OAuthClient(server)
    tokens = client.tokens()
    assert client.revoke(tokens["refresh_token"], token_type_hint="refresh_token").status_code == 200
    refused = client.refresh(tokens["refresh_token"])
    assert refused.status_code == 400
    assert refused.json()["error"] == "invalid_grant"
    assert mcp_status(server, tokens["access_token"]) == 200


def test_revoking_an_unknown_token_succeeds(make_server: ServerFactory) -> None:
    assert OAuthClient(make_server()).revoke("never-issued").status_code == 200


def test_revocation_by_an_unknown_client_is_refused(make_server: ServerFactory) -> None:
    response = OAuthClient(make_server(), client_id="nobody").revoke("never-issued")
    assert response.status_code == 401
    assert response.json()["error"] == "invalid_client"


def test_revocation_with_a_wrong_secret_is_refused(make_server: ServerFactory) -> None:
    response = OAuthClient(make_server(), "confidential-client", "wrong").revoke("never-issued")
    assert response.status_code == 401


def test_a_client_cannot_revoke_another_clients_tokens(make_server: ServerFactory) -> None:
    server = make_server(consent="auto", **STRICT_AUDIENCE)
    tokens = confidential(server).tokens()
    intruder = OAuthClient(server)
    for token in (tokens["access_token"], tokens["refresh_token"]):
        response = intruder.revoke(token)
        assert response.status_code == 400
        assert response.json()["error"] == "unauthorized_client"
    assert mcp_status(server, tokens["access_token"]) == 200
    assert confidential(server).refresh(tokens["refresh_token"]).status_code == 200


def test_a_revoked_opaque_access_token_is_refused(make_server: ServerFactory) -> None:
    server = make_server(consent="auto", token_format="opaque", **STRICT_AUDIENCE)
    client = OAuthClient(server)
    access_token = client.tokens()["access_token"]
    assert client.revoke(access_token).status_code == 200
    assert mcp_status(server, access_token) == 401
