from __future__ import annotations

import time
import uuid
from typing import Any

ACCESS_TOKEN_SECONDS = 3600


class AccessClaims:
    def __init__(self, issuer: str) -> None:
        self._issuer = issuer

    def minted(self, subject: str, scope: str, client_id: str, resource: str | None) -> dict[str, Any]:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self._issuer,
            "sub": subject,
            "scope": scope,
            "client_id": client_id,
            "iat": now,
            "exp": now + ACCESS_TOKEN_SECONDS,
            "jti": uuid.uuid4().hex,
        }
        return {**claims, "aud": resource} if resource else claims
