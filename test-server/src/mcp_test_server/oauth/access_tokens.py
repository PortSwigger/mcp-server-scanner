from __future__ import annotations

from enum import StrEnum
from typing import Protocol

from mcp_test_server.oauth.access_claims import AccessClaims
from mcp_test_server.oauth.signer import JwtSigner
from mcp_test_server.oauth.token_ledger import TokenLedger


class AccessTokenIssuer(Protocol):
    def code_flow_token(self, subject: str, scope: str, client_id: str, resource: str | None) -> str: ...

    def service_token(self, client_id: str, scope: str, resource: str | None) -> str: ...


class OpaqueTokenIssuer:
    def __init__(self, issuer: str, ledger: TokenLedger) -> None:
        self._claims = AccessClaims(issuer)
        self._ledger = ledger

    def code_flow_token(self, subject: str, scope: str, client_id: str, resource: str | None) -> str:
        return self._ledger.record(self._claims.minted(subject, scope, client_id, resource))

    def service_token(self, client_id: str, scope: str, resource: str | None) -> str:
        return self._ledger.record(self._claims.minted(client_id, scope, client_id, resource))


class TokenFormat(StrEnum):
    JWT = "jwt"
    OPAQUE = "opaque"

    def issuer(self, signer: JwtSigner, ledger: TokenLedger) -> AccessTokenIssuer:
        return OpaqueTokenIssuer(signer.issuer, ledger) if self is TokenFormat.OPAQUE else signer
