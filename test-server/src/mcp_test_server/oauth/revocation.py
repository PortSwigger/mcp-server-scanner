from __future__ import annotations

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from mcp_test_server.oauth.client_auth import ClientAuthenticator, invalid_client, request_form
from mcp_test_server.oauth.clients import RegisteredClient
from mcp_test_server.oauth.server_context import AuthorizationServerContext


class RevocationEndpoint:
    def __init__(self, context: AuthorizationServerContext) -> None:
        self._context = context
        self._authenticator = ClientAuthenticator(context.clients)

    async def handle(self, request: Request) -> Response:
        form = await request_form(request)
        client = self._authenticator.authenticate(request, form)
        if client is None:
            return invalid_client()
        token = form.get("token", "")
        if not (self._revoke_refresh_token(client, token) and self._revoke_access_token(client, token)):
            return JSONResponse({"error": "unauthorized_client"}, status_code=400)
        return Response(status_code=200)

    def _revoke_refresh_token(self, client: RegisteredClient, token: str) -> bool:
        grant = self._context.grants.refresh_grant(token)
        if grant is None:
            return True
        if grant.client_id != client.client_id:
            return False
        self._context.grants.revoke_refresh_token(token)
        return True

    def _revoke_access_token(self, client: RegisteredClient, token: str) -> bool:
        claims = self._context.issued_tokens.live_claims(token)
        if claims is None:
            return True
        if claims.get("client_id") != client.client_id:
            return False
        self._context.issued_tokens.revoke(claims)
        return True
