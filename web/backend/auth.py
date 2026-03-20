"""API key authentication with brute-force protection for the RedBot web dashboard."""

from __future__ import annotations

import hmac
import os
import time

from fastapi import Depends, HTTPException, Request, WebSocket, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

_bearer = HTTPBearer(auto_error=False)

API_KEY = os.environ.get("REDBOT_API_KEY", "redbot-demo-key")

# ── In-memory brute-force tracking ────────────────────────────────────
# key = IP address, value = (fail_count, first_fail_timestamp)
_fail_tracker: dict[str, tuple[int, float]] = {}

# Lock out an IP after this many failed attempts within the window
MAX_AUTH_FAILURES = 10
# Time window in seconds (15 minutes)
LOCKOUT_WINDOW = 900
# Lockout duration after exceeding max failures (30 minutes)
LOCKOUT_DURATION = 1800


def _get_client_ip(request: Request) -> str:
    """Extract real client IP, respecting X-Real-IP from nginx."""
    return request.headers.get("x-real-ip", request.client.host if request.client else "unknown")


def _check_ip_lockout(ip: str) -> None:
    """Raise 429 if IP is locked out from too many failed auth attempts."""
    info = _fail_tracker.get(ip)
    if info is None:
        return
    fail_count, first_fail_time = info
    now = time.monotonic()

    # If we're past the lockout duration, reset
    if now - first_fail_time > LOCKOUT_DURATION:
        _fail_tracker.pop(ip, None)
        return

    if fail_count >= MAX_AUTH_FAILURES:
        remaining = int(LOCKOUT_DURATION - (now - first_fail_time))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed authentication attempts. Try again in {remaining}s.",
            headers={"Retry-After": str(remaining)},
        )


def _record_auth_failure(ip: str) -> None:
    """Record a failed auth attempt for the given IP."""
    now = time.monotonic()
    info = _fail_tracker.get(ip)
    if info is None or now - info[1] > LOCKOUT_WINDOW:
        _fail_tracker[ip] = (1, now)
    else:
        _fail_tracker[ip] = (info[0] + 1, info[1])


def _clear_auth_failures(ip: str) -> None:
    """Clear failure tracking on successful auth."""
    _fail_tracker.pop(ip, None)


def _verify_key(key: str) -> bool:
    """Constant-time comparison to prevent timing attacks."""
    return hmac.compare_digest(key, API_KEY)


async def require_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> str:
    """Dependency that enforces API key auth on HTTP routes."""
    ip = _get_client_ip(request)
    _check_ip_lockout(ip)

    if credentials is None or not _verify_key(credentials.credentials):
        _record_auth_failure(ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "Bearer"},
        )
    _clear_auth_failures(ip)
    return credentials.credentials


async def require_auth_with_ip(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> tuple[str, str]:
    """Like require_auth but also returns client IP."""
    key = await require_auth(request, credentials)
    ip = _get_client_ip(request)
    return key, ip


async def check_auth_lockout(request: Request) -> str:
    """Check lockout before auth validation (for /api/auth endpoint)."""
    ip = _get_client_ip(request)
    _check_ip_lockout(ip)
    return ip


async def ws_auth(websocket: WebSocket) -> bool:
    """Validate WebSocket connection via query param ?token=<key>."""
    token = websocket.query_params.get("token", "")
    if not _verify_key(token):
        await websocket.close(code=4001, reason="Unauthorized")
        return False
    return True
