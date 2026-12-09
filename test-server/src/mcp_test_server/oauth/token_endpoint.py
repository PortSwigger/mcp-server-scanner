from __future__ import annotations

import base64
import hashlib
import hmac
from collections.abc import Mapping
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from mcp_test_server.oauth.access_claims import ACCESS_TOKEN_SECONDS
from mcp_test_server.oauth.client_auth import presented_credentials, request_form
from mcp_test_server.oauth.clients import CLIENT_CREDENTIALS, RegisteredClient
from mcp_test_server.oauth.grants import RefreshGrant
from mcp_test_server.oauth.server_context import DEFAULT_SCOPE, AuthorizationServerContext


class TokenError(Exception):
    def __init__(self, error: str, status_code: int = 400) -> None:
        super().__init__(error)
        self.error = error
        self.status_code = status_code


class TokenEndpoint:
    def __init__(self, context: AuthorizationServerContext) -> None:
        self._context = context

    async def handle(self, request: Request) -> Response:
        form = await request_form(request)
        client_id, secret = presented_credentials(request, form)
        try:
            client = self._client(client_id)
            grant_type = form.get("grant_type")
            if grant_type == "authorization_code":
                return await self._exchange_code(client, secret, form)
            if grant_type == "refresh_token":
                return self._refresh(client, secret, form)
            if grant_type == CLIENT_CREDENTIALS and self._context.client_credentials:
                return self._client_credentials(client, secret, form)
            raise TokenError("unsupported_grant_type")
        except TokenError as error:
            return JSONResponse({"error": error.error}, status_code=error.status_code)

    def _client(self, client_id: str | None) -> RegisteredClient:
        client = self._context.clients.get(client_id or "")
        if client is None:
            raise TokenError("invalid_client", 401)
        return client

    async def _exchange_code(self, client: RegisteredClient, secret: str | None, form: Mapping[str, str]) -> Response:
        if client.confidential and not hmac.compare_digest(secret or "", client.secret or ""):
            raise TokenError("invalid_client", 401)
        grant = await self._context.grants.redeem_code(form.get("code", ""))
        if grant is None or grant.client_id != client.client_id:
            raise TokenError("invalid_grant")
        if form.get("redirect_uri", grant.redirect_uri) != grant.redirect_uri:
            raise TokenError("invalid_grant")
        if not _pkce_matches(grant.code_challenge, form.get("code_verifier")):
            raise TokenError("invalid_grant")
        issued = RefreshGrant(client.client_id, grant.scope, grant.subject, form.get("resource", grant.resource))
        return self._issue(client, issued, self._context.grants.issue_refresh_token(issued))

    def _refresh(self, client: RegisteredClient, secret: str | None, form: Mapping[str, str]) -> Response:
        grant = self._context.grants.refresh_grant(form.get("refresh_token", ""))
        if grant is None or grant.client_id != client.client_id:
            raise TokenError("invalid_grant")
        if not self._context.refresh_policy.client_authenticated(client, secret):
            raise TokenError("invalid_client", 401)
        scope = self._context.refresh_policy.granted_scope(grant.scope, form.get("scope"))
        if scope is None:
            raise TokenError("invalid_scope")
        resource = self._refresh_resource(grant, form.get("resource"))
        refresh_token = self._next_refresh_token(form["refresh_token"])
        return self._issue(client, RefreshGrant(client.client_id, scope, grant.subject, resource), refresh_token)

    def _refresh_resource(self, grant: RefreshGrant, requested: str | None) -> str | None:
        honoured = self._context.refresh_policy.requested_resource(requested)
        if honoured is None:
            return grant.resource
        if not _absolute_url(honoured):
            raise TokenError("invalid_target")
        return honoured

    def _next_refresh_token(self, presented: str) -> str:
        if not self._context.refresh_policy.rotates:
            return presented
        rotated = self._context.grants.rotate_refresh_token(presented)
        if rotated is None:
            raise TokenError("invalid_grant")
        return rotated

    def _client_credentials(self, client: RegisteredClient, secret: str | None,
                            form: Mapping[str, str]) -> Response:
        if not client.confidential or not hmac.compare_digest(secret or "", client.secret or ""):
            raise TokenError("invalid_client", 401)
        if not client.allows(CLIENT_CREDENTIALS):
            raise TokenError("unauthorized_client")
        access_token = self._context.access_tokens.service_token(client.client_id, DEFAULT_SCOPE, form.get("resource"))
        return JSONResponse(
            {"access_token": access_token, "token_type": "Bearer", "expires_in": ACCESS_TOKEN_SECONDS,
             "scope": DEFAULT_SCOPE},
            headers={"Cache-Control": "no-store"},
        )

    def _issue(self, client: RegisteredClient, grant: RefreshGrant, refresh_token: str) -> Response:
        access_token = self._context.access_tokens.code_flow_token(grant.subject, grant.scope, client.client_id,
                                                                   grant.resource)
        return JSONResponse(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": ACCESS_TOKEN_SECONDS,
                "refresh_token": refresh_token,
                "scope": grant.scope,
            },
            headers={"Cache-Control": "no-store"},
        )


def _absolute_url(value: str) -> bool:
    parts = urlsplit(value)
    return bool(parts.scheme and parts.netloc)


def _pkce_matches(challenge: str | None, verifier: str | None) -> bool:
    if challenge is None:
        return True
    if verifier is None:
        return False
    digest = hashlib.sha256(verifier.encode()).digest()
    return hmac.compare_digest(base64.urlsafe_b64encode(digest).rstrip(b"=").decode(), challenge)
