from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt

from tests.support import BASE_URL, McpSession, TestServer, pkce_pair

MCP_RESOURCE = f"{BASE_URL}/mcp"
FOREIGN_RESOURCE = "https://scancheck-foreign.example/api"
CALLBACK = "https://client.example/callback"
STRICT_AUDIENCE = {"default_mode": "safe", "vulns": {"unauthenticated_execution": "safe"}}
LAX_AUDIENCE = {"default_mode": "safe",
                "vulns": {"unauthenticated_execution": "safe", "jwt_wrong_audience": "vulnerable"}}


class OAuthClient:
    def __init__(self, server: TestServer, client_id: str = "public-client", secret: str | None = None) -> None:
        self.server = server
        self.client_id = client_id
        self.secret = secret

    def tokens(self, resource: str | None = MCP_RESOURCE) -> dict[str, Any]:
        verifier, challenge = pkce_pair()
        bound = {"resource": resource} if resource else {}
        authorized = self.server.client.get("/authorize", params={
            "response_type": "code", "client_id": self.client_id, "redirect_uri": CALLBACK, "state": "s",
            "code_challenge": challenge, "code_challenge_method": "S256", "scope": "mcp:tools", **bound})
        code = parse_qs(urlsplit(authorized.headers["location"]).query)["code"][0]
        issued = self.post("/token", grant_type="authorization_code", code=code, redirect_uri=CALLBACK,
                           code_verifier=verifier)
        assert issued.status_code == 200, issued.text
        return dict(issued.json())

    def refresh(self, refresh_token: str, **form: str) -> httpx.Response:
        return self.post("/token", grant_type="refresh_token", refresh_token=refresh_token, **form)

    def refreshed(self, refresh_token: str, **form: str) -> dict[str, Any]:
        response = self.refresh(refresh_token, **form)
        assert response.status_code == 200, response.text
        return dict(response.json())

    def revoke(self, token: str, **form: str) -> httpx.Response:
        return self.post("/revoke", token=token, **form)

    def introspect(self, token: str, **form: str) -> httpx.Response:
        return self.post("/introspect", token=token, **form)

    def post(self, path: str, **form: str) -> httpx.Response:
        if self.secret is None:
            return self.server.client.post(path, data={"client_id": self.client_id, **form})
        return self.server.client.post(path, data=form, auth=(self.client_id, self.secret))


def confidential(server: TestServer) -> OAuthClient:
    return OAuthClient(server, "confidential-client", "confidential-secret")


def service_client(server: TestServer) -> OAuthClient:
    response = server.client.post("/register", json={"client_name": "ScanCheck service",
                                                     "grant_types": ["client_credentials"],
                                                     "token_endpoint_auth_method": "client_secret_basic"})
    assert response.status_code == 201, response.text
    return OAuthClient(server, response.json()["client_id"], response.json()["client_secret"])


def service_token(client: OAuthClient, **form: str) -> str:
    response = client.post("/token", grant_type="client_credentials", **form)
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


def claims(token: str) -> dict[str, Any]:
    return dict(jwt.decode(token, options={"verify_signature": False}))


def mcp_status(server: TestServer, token: str) -> int:
    return McpSession(server.client, {"Authorization": f"Bearer {token}"}).initialize().status_code
