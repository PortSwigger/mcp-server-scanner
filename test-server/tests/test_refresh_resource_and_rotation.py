from __future__ import annotations

import pytest

from mcp_test_server.settings import ServerSettings, settings_from_environment
from tests.conftest import ServerFactory
from tests.oauth_support import (
    FOREIGN_RESOURCE,
    LAX_AUDIENCE,
    MCP_RESOURCE,
    STRICT_AUDIENCE,
    OAuthClient,
    claims,
    mcp_status,
    service_client,
    service_token,
)


def test_refresh_ignores_a_requested_resource_by_default(make_server: ServerFactory) -> None:
    client = OAuthClient(make_server(consent="auto"))
    refreshed = client.refreshed(client.tokens()["refresh_token"], resource=FOREIGN_RESOURCE)
    assert claims(refreshed["access_token"])["aud"] == MCP_RESOURCE


def test_honouring_refresh_mints_the_access_token_for_the_requested_resource(make_server: ServerFactory) -> None:
    client = OAuthClient(make_server(consent="auto", refresh_resource="honour"))
    refreshed = client.refreshed(client.tokens()["refresh_token"], resource=FOREIGN_RESOURCE)
    assert claims(refreshed["access_token"])["aud"] == FOREIGN_RESOURCE


def test_honouring_refresh_keeps_the_grants_resource_when_none_is_requested(make_server: ServerFactory) -> None:
    client = OAuthClient(make_server(consent="auto", refresh_resource="honour"))
    refresh_token = client.tokens()["refresh_token"]
    client.refreshed(refresh_token, resource=FOREIGN_RESOURCE)
    assert claims(client.refreshed(refresh_token)["access_token"])["aud"] == MCP_RESOURCE


def test_honouring_refresh_of_an_unbound_grant_stays_unbound_without_a_resource(make_server: ServerFactory) -> None:
    client = OAuthClient(make_server(consent="auto", refresh_resource="honour"))
    refresh_token = client.tokens(resource=None)["refresh_token"]
    assert claims(client.refreshed(refresh_token, resource=FOREIGN_RESOURCE)["access_token"])["aud"] \
        == FOREIGN_RESOURCE
    assert "aud" not in claims(client.refreshed(refresh_token)["access_token"])


def test_honouring_refresh_refuses_a_resource_that_is_not_an_absolute_url(make_server: ServerFactory) -> None:
    client = OAuthClient(make_server(consent="auto", refresh_resource="honour"))
    response = client.refresh(client.tokens()["refresh_token"], resource="/not-absolute")
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_target"


@pytest.mark.parametrize(("modes", "status"), [(LAX_AUDIENCE, 200), (STRICT_AUDIENCE, 401)])
def test_a_token_refreshed_for_another_resource_is_accepted_only_without_audience_checks(
        make_server: ServerFactory, modes: dict[str, object], status: int) -> None:
    server = make_server(consent="auto", refresh_resource="honour", **modes)
    client = OAuthClient(server)
    refreshed = client.refreshed(client.tokens()["refresh_token"], resource=FOREIGN_RESOURCE)
    assert mcp_status(server, refreshed["access_token"]) == status


def test_a_service_token_for_another_resource_names_that_resource(make_server: ServerFactory) -> None:
    server = make_server()
    assert claims(service_token(service_client(server), resource=FOREIGN_RESOURCE))["aud"] == FOREIGN_RESOURCE


def test_without_rotation_refresh_returns_the_presented_refresh_token(make_server: ServerFactory) -> None:
    client = OAuthClient(make_server(consent="auto"))
    refresh_token = client.tokens()["refresh_token"]
    assert client.refreshed(refresh_token)["refresh_token"] == refresh_token
    assert client.refresh(refresh_token).status_code == 200


def test_rotation_returns_a_new_refresh_token_and_invalidates_the_presented_one(make_server: ServerFactory) -> None:
    client = OAuthClient(make_server(consent="auto", refresh_rotation="on"))
    original = client.tokens()["refresh_token"]
    rotated = client.refreshed(original)["refresh_token"]
    assert rotated != original
    reused = client.refresh(original)
    assert reused.status_code == 400
    assert reused.json()["error"] == "invalid_grant"
    assert client.refreshed(rotated)["refresh_token"] not in (original, rotated)


def test_rotated_refresh_tokens_keep_the_grants_original_resource(make_server: ServerFactory) -> None:
    client = OAuthClient(make_server(consent="auto", refresh_resource="honour", refresh_rotation="on"))
    foreign = client.refreshed(client.tokens()["refresh_token"], resource=FOREIGN_RESOURCE)
    assert claims(foreign["access_token"])["aud"] == FOREIGN_RESOURCE
    named = client.refreshed(foreign["refresh_token"], resource=MCP_RESOURCE)
    assert claims(named["access_token"])["aud"] == MCP_RESOURCE
    assert claims(client.refreshed(named["refresh_token"])["access_token"])["aud"] == MCP_RESOURCE


def test_new_refresh_settings_read_from_the_environment() -> None:
    settings = ServerSettings.from_mapping(settings_from_environment(
        {"MCP_TEST_REFRESH_RESOURCE": "honour", "MCP_TEST_REFRESH_ROTATION": "on"}))
    assert settings.refresh_resource.value == "honour"
    assert settings.refresh_rotation is True


def test_refresh_settings_default_to_todays_behaviour() -> None:
    settings = ServerSettings()
    assert settings.refresh_resource.value == "ignore"
    assert settings.refresh_rotation is False


def test_token_lifecycle_settings_read_from_cli_flags() -> None:
    from mcp_test_server.cli import build_parser, cli_layer

    arguments = build_parser().parse_args(["--refresh-resource", "honour", "--refresh-rotation", "on",
                                           "--token-format", "opaque"])
    settings = ServerSettings.from_mapping(cli_layer(arguments))
    assert (settings.refresh_resource.value, settings.refresh_rotation, settings.token_format.value) \
        == ("honour", True, "opaque")
