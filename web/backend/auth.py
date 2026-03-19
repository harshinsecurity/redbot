"""Simple API key authentication for the RedBot web dashboard."""

from __future__ import annotations

import hmac
import os

from fastapi import Depends, HTTPException, Request, WebSocket, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

_bearer = HTTPBearer(auto_error=False)

API_KEY = os.environ.get("REDBOT_API_KEY", "redbot-demo-key")


def _verify_key(key: str) -> bool:
    """Constant-time comparison to prevent timing attacks."""
    return hmac.compare_digest(key, API_KEY)


async def require_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> str:
    """Dependency that enforces API key auth on HTTP routes."""
    if credentials is None or not _verify_key(credentials.credentials):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return credentials.credentials


async def ws_auth(websocket: WebSocket) -> bool:
    """Validate WebSocket connection via query param ?token=<key>."""
    token = websocket.query_params.get("token", "")
    if not _verify_key(token):
        await websocket.close(code=4001, reason="Unauthorized")
        return False
    return True
