from __future__ import annotations

import pytest

from mcp_test_server.settings import ServerSettings, settings_from_environment
from tests.conftest import ServerFactory
from tests.oauth_support import (
    FOREIGN_RESOURCE,
    LAX_AUDIENCE,
    STRICT_AUDIENCE,
    OAuthClient,
    claims,
    mcp_status,
    service_client,
    service_token,
)


def _opaque(token: str) -> bool:
    return token.count(".") == 0 and len(token) >= 32


def test_jwt_is_the_default_token_format(make_server: ServerFactory) -> None:
    assert ServerSettings().token_format.value == "jwt"
    assert claims(OAuthClient(make_server(consent="auto")).tokens()["access_token"])["sub"]


def test_every_grant_issues_opaque_access_tokens(make_server: ServerFactory) -> None:
    server = make_server(consent="auto", token_format="opaque")
    client = OAuthClient(server)
    tokens = client.tokens()
    assert _opaque(tokens["access_token"])
    assert _opaque(client.refreshed(tokens["refresh_token"])["access_token"])
    assert _opaque(service_token(service_client(server)))


def test_an_opaque_token_for_this_server_is_accepted(make_server: ServerFactory) -> None:
    server = make_server(consent="auto", token_format="opaque", **STRICT_AUDIENCE)
    client = OAuthClient(server)
    tokens = client.tokens()
    assert mcp_status(server, tokens["access_token"]) == 200
    assert mcp_status(server, client.refreshed(tokens["refresh_token"])["access_token"]) == 200


def test_an_altered_opaque_token_is_refused(make_server: ServerFactory) -> None:
    server = make_server(consent="auto", token_format="opaque", **STRICT_AUDIENCE)
    access_token = OAuthClient(server).tokens()["access_token"]
    assert mcp_status(server, access_token[:-1] + ("A" if access_token[-1] != "A" else "B")) == 401
    assert mcp_status(server, "never-issued-opaque-token") == 401


@pytest.mark.parametrize(("modes", "status"), [(LAX_AUDIENCE, 200), (STRICT_AUDIENCE, 401)])
def test_an_opaque_token_without_this_servers_audience_is_accepted_only_without_audience_checks(
        make_server: ServerFactory, modes: dict[str, object], status: int) -> None:
    server = make_server(token_format="opaque", **modes)
    assert mcp_status(server, service_token(service_client(server))) == status


@pytest.mark.parametrize(("modes", "status"), [(LAX_AUDIENCE, 200), (STRICT_AUDIENCE, 401)])
def test_an_opaque_token_refreshed_for_another_resource_follows_the_audience_check(
        make_server: ServerFactory, modes: dict[str, object], status: int) -> None:
    server = make_server(consent="auto", token_format="opaque", refresh_resource="honour", **modes)
    client = OAuthClient(server)
    refreshed = client.refreshed(client.tokens()["refresh_token"], resource=FOREIGN_RESOURCE)
    assert mcp_status(server, refreshed["access_token"]) == status


def test_token_format_reads_from_the_environment() -> None:
    settings = ServerSettings.from_mapping(settings_from_environment({"MCP_TEST_TOKEN_FORMAT": "opaque"}))
    assert settings.token_format.value == "opaque"
