from __future__ import annotations

import base64
import binascii
import hmac
from collections.abc import Mapping
from urllib.parse import unquote

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from mcp_test_server.oauth.clients import ClientRegistry, RegisteredClient


async def request_form(request: Request) -> dict[str, str]:
    return {key: str(value) for key, value in (await request.form()).items()}


def presented_credentials(request: Request, form: Mapping[str, str]) -> tuple[str | None, str | None]:
    scheme, _, encoded = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() == "basic":
        try:
            client_id, _, secret = base64.b64decode(encoded).decode().partition(":")
        except (binascii.Error, UnicodeDecodeError):
            return None, None
        return unquote(client_id), unquote(secret)
    return form.get("client_id"), form.get("client_secret")


def invalid_client() -> Response:
    return JSONResponse({"error": "invalid_client"}, status_code=401)


class ClientAuthenticator:
    def __init__(self, clients: ClientRegistry) -> None:
        self._clients = clients

    def authenticate(self, request: Request, form: Mapping[str, str]) -> RegisteredClient | None:
        client_id, secret = presented_credentials(request, form)
        client = self._clients.get(client_id or "")
        if client is None:
            return None
        if client.confidential and not hmac.compare_digest(secret or "", client.secret or ""):
            return None
        return client
