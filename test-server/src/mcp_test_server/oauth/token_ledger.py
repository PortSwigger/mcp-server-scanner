from __future__ import annotations

import secrets
import threading
from typing import Any


class TokenLedger:
    def __init__(self) -> None:
        self._opaque: dict[str, dict[str, Any]] = {}
        self._revoked_ids: set[str] = set()
        self._lock = threading.Lock()

    def record(self, claims: dict[str, Any]) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._opaque[token] = dict(claims)
        return token

    def recorded(self, token: str) -> dict[str, Any] | None:
        with self._lock:
            claims = self._opaque.get(token)
        return None if claims is None else dict(claims)

    def revoke(self, token_id: str) -> None:
        with self._lock:
            self._revoked_ids.add(token_id)

    def revoked(self, token_id: Any) -> bool:
        with self._lock:
            return token_id in self._revoked_ids
