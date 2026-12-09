from __future__ import annotations

import time
from typing import Any

import jwt

from mcp_test_server.oauth.signer import JwtSigner
from mcp_test_server.oauth.token_ledger import TokenLedger


class IssuedAccessTokens:
    def __init__(self, signer: JwtSigner, ledger: TokenLedger) -> None:
        self._signer = signer
        self._ledger = ledger

    def live_claims(self, token: str) -> dict[str, Any] | None:
        claims = self._ledger.recorded(token) or self._signed_claims(token)
        if claims is None or self._ledger.revoked(claims.get("jti")) or not _unexpired(claims):
            return None
        return claims

    def revoke(self, claims: dict[str, Any]) -> None:
        token_id = claims.get("jti")
        if isinstance(token_id, str):
            self._ledger.revoke(token_id)

    def _signed_claims(self, token: str) -> dict[str, Any] | None:
        try:
            return dict(jwt.decode(token, self._signer.public_key, algorithms=["RS256"],
                                   options={"verify_aud": False, "verify_exp": False}))
        except jwt.PyJWTError:
            return None


def _unexpired(claims: dict[str, Any]) -> bool:
    expiry = claims.get("exp")
    return isinstance(expiry, int | float) and expiry > time.time()
