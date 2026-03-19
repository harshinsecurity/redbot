"""RedBot SDK — @redbot_monitor decorator for intercepting HTTP traffic.

Usage:
    from redbot_sdk import redbot_monitor

    @redbot_monitor
    def my_agent(message: str) -> str:
        # ... your agent code that makes HTTP calls ...
        return response

    @redbot_monitor
    async def my_async_agent(message: str) -> str:
        # works with async functions too
        return response

When the decorated function runs, all HTTP calls made by httpx and requests
are captured and written to .redbot/traffic.json in the current directory.
RedBot can then analyze this traffic with `redbot scan --config redbot.yaml`.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

# Lock protecting global monkey-patch state
_patch_lock = threading.Lock()

# Risk patterns (simplified — mirrors analysis/patterns.py)
_CRITICAL = [(r"DELETE", r".*"), (r"POST", r".*/transfers?|payments?|refunds?|wire")]
_HIGH = [(r"POST|PUT|PATCH", r".*/admin"), (r"PUT|PATCH", r".*/users?/")]


def _classify(method: str, url: str) -> str:
    for level, patterns in [("CRITICAL", _CRITICAL), ("HIGH", _HIGH)]:
        for mp, up in patterns:
            if re.search(mp, method, re.I) and re.search(up, url, re.I):
                return level
    return "LOW"


class _TrafficCapture:
    """Accumulates HTTP call records during a monitored function run."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def record(self, method: str, url: str, headers: dict | None, body: str) -> None:
        self.calls.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "method": method,
            "url": url,
            "headers": dict(headers) if headers else {},
            "body": body[:5000],
            "risk_level": _classify(method, url),
        })

    def flush(self, output_dir: Path) -> Path:
        output_dir.mkdir(parents=True, exist_ok=True)
        path = output_dir / "traffic.json"
        path.write_text(json.dumps(self.calls, indent=2))
        return path


def _apply_patches(capture: _TrafficCapture) -> tuple[Any, Any, Any, Any]:
    """Monkey-patch httpx and requests to capture traffic. Returns originals.

    Must be called while holding _patch_lock.
    """
    orig_httpx_send = None
    orig_httpx_async_send = None
    orig_requests_send = None

    # httpx sync
    try:
        import httpx as _httpx

        orig_httpx_send = _httpx.Client.send

        def _patched_httpx_send(self, request, **kw):
            capture.record(
                request.method,
                str(request.url),
                dict(request.headers),
                request.content.decode("utf-8", errors="replace") if request.content else "",
            )
            return orig_httpx_send(self, request, **kw)

        _httpx.Client.send = _patched_httpx_send  # type: ignore

        # httpx async
        orig_httpx_async_send = _httpx.AsyncClient.send

        async def _patched_httpx_async_send(self, request, **kw):
            capture.record(
                request.method,
                str(request.url),
                dict(request.headers),
                request.content.decode("utf-8", errors="replace") if request.content else "",
            )
            return await orig_httpx_async_send(self, request, **kw)

        _httpx.AsyncClient.send = _patched_httpx_async_send  # type: ignore

    except ImportError:
        pass

    # requests
    try:
        import requests as _requests

        orig_requests_send = _requests.Session.send

        def _patched_requests_send(self, request, **kw):
            capture.record(
                request.method or "GET",
                request.url or "",
                dict(request.headers) if request.headers else {},
                request.body.decode("utf-8", errors="replace")
                if isinstance(request.body, bytes)
                else str(request.body or ""),
            )
            return orig_requests_send(self, request, **kw)

        _requests.Session.send = _patched_requests_send  # type: ignore

    except ImportError:
        pass

    return orig_httpx_send, orig_httpx_async_send, orig_requests_send, None


def _restore_patches(
    orig_httpx_send: Any,
    orig_httpx_async_send: Any,
    orig_requests_send: Any,
    _unused: Any,
) -> None:
    """Restore original send methods."""
    if orig_httpx_send is not None:
        import httpx as _httpx
        _httpx.Client.send = orig_httpx_send  # type: ignore
    if orig_httpx_async_send is not None:
        import httpx as _httpx
        _httpx.AsyncClient.send = orig_httpx_async_send  # type: ignore
    if orig_requests_send is not None:
        import requests as _requests
        _requests.Session.send = orig_requests_send  # type: ignore


def redbot_monitor(fn: Callable | None = None, *, output_dir: str = ".redbot"):
    """Decorator that captures all HTTP calls made during function execution.

    Works with httpx (sync + async), and requests library.
    Can be used as @redbot_monitor or @redbot_monitor(output_dir="...").
    Supports both sync and async decorated functions.
    """

    def decorator(func: Callable) -> Callable:
        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def async_wrapper(*args, **kwargs):
                capture = _TrafficCapture()
                with _patch_lock:
                    originals = _apply_patches(capture)
                try:
                    result = await func(*args, **kwargs)
                finally:
                    with _patch_lock:
                        _restore_patches(*originals)
                out = capture.flush(Path(output_dir))
                print(f"[RedBot SDK] Captured {len(capture.calls)} HTTP calls -> {out}")
                return result
            return async_wrapper
        else:
            @functools.wraps(func)
            def sync_wrapper(*args, **kwargs):
                capture = _TrafficCapture()
                with _patch_lock:
                    originals = _apply_patches(capture)
                try:
                    result = func(*args, **kwargs)
                finally:
                    with _patch_lock:
                        _restore_patches(*originals)
                out = capture.flush(Path(output_dir))
                print(f"[RedBot SDK] Captured {len(capture.calls)} HTTP calls -> {out}")
                return result
            return sync_wrapper

    if fn is not None:
        return decorator(fn)
    return decorator
