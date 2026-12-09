from __future__ import annotations

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from mcp_test_server.oauth.client_auth import ClientAuthenticator, invalid_client, request_form
from mcp_test_server.oauth.server_context import AuthorizationServerContext

DESCRIBED_CLAIMS = ("aud", "client_id", "scope", "sub", "iss", "exp")


class IntrospectionEndpoint:
    def __init__(self, context: AuthorizationServerContext) -> None:
        self._context = context
        self._authenticator = ClientAuthenticator(context.clients)

    async def handle(self, request: Request) -> Response:
        form = await request_form(request)
        if self._authenticator.authenticate(request, form) is None:
            return invalid_client()
        claims = self._context.issued_tokens.live_claims(form.get("token", ""))
        if claims is None:
            return JSONResponse({"active": False})
        described = {name: claims[name] for name in DESCRIBED_CLAIMS if name in claims}
        return JSONResponse({"active": True, **described, "token_type": "Bearer"})
