"""Redis-backed scan storage for the RedBot web dashboard."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime

import redis.asyncio as aioredis

from .models import ScanListItem, ScanStatus

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6380/0")
SCAN_TTL = int(os.environ.get("SCAN_TTL_SECONDS", 86400))  # 24h default

_PREFIX = "redbot:scan:"
_LIST_KEY = "redbot:scans"


class ScanStore:
    """Async Redis-backed scan persistence."""

    def __init__(self) -> None:
        self._redis: aioredis.Redis | None = None

    async def connect(self) -> None:
        self._redis = aioredis.from_url(REDIS_URL, decode_responses=True)
        await self._redis.ping()

    async def close(self) -> None:
        if self._redis:
            await self._redis.aclose()

    @property
    def redis(self) -> aioredis.Redis:
        assert self._redis is not None, "ScanStore not connected"
        return self._redis

    # ── Scan metadata ─────────────────────────────────────────────────

    async def create_scan(self, scan_id: str, name: str, config_yaml: str) -> None:
        """Register a new scan."""
        meta = {
            "id": scan_id,
            "name": name or f"Scan {scan_id[:8]}",
            "status": ScanStatus.QUEUED.value,
            "created_at": datetime.now(UTC).isoformat(),
            "completed_at": None,
            "config_yaml": config_yaml,
            "total_attacks": 0,
            "succeeded_attacks": 0,
            "total_violations": 0,
            "critical": 0,
            "high": 0,
            "error_message": None,
        }
        await self.redis.set(f"{_PREFIX}{scan_id}:meta", json.dumps(meta), ex=SCAN_TTL)
        await self.redis.lpush(_LIST_KEY, scan_id)
        # Keep list bounded (max 100 scans)
        await self.redis.ltrim(_LIST_KEY, 0, 99)

    async def update_status(self, scan_id: str, status: ScanStatus, **kwargs) -> None:
        """Update scan metadata fields."""
        key = f"{_PREFIX}{scan_id}:meta"
        raw = await self.redis.get(key)
        if not raw:
            return
        meta = json.loads(raw)
        meta["status"] = status.value
        meta.update(kwargs)
        if status in (ScanStatus.COMPLETED, ScanStatus.FAILED):
            meta["completed_at"] = datetime.now(UTC).isoformat()
        await self.redis.set(key, json.dumps(meta), ex=SCAN_TTL)

    async def get_meta(self, scan_id: str) -> dict | None:
        raw = await self.redis.get(f"{_PREFIX}{scan_id}:meta")
        return json.loads(raw) if raw else None

    # ── Scan result (full JSON) ───────────────────────────────────────

    async def save_result(self, scan_id: str, result_json: str) -> None:
        await self.redis.set(f"{_PREFIX}{scan_id}:result", result_json, ex=SCAN_TTL)

    async def get_result(self, scan_id: str) -> str | None:
        return await self.redis.get(f"{_PREFIX}{scan_id}:result")

    # ── List / Delete ─────────────────────────────────────────────────

    async def list_scans(self) -> list[ScanListItem]:
        scan_ids = await self.redis.lrange(_LIST_KEY, 0, 99)
        items = []
        for sid in scan_ids:
            meta = await self.get_meta(sid)
            if meta:
                items.append(ScanListItem(
                    id=meta["id"],
                    name=meta.get("name", ""),
                    status=ScanStatus(meta["status"]),
                    created_at=meta["created_at"],
                    completed_at=meta.get("completed_at"),
                    total_attacks=meta.get("total_attacks", 0),
                    succeeded_attacks=meta.get("succeeded_attacks", 0),
                    total_violations=meta.get("total_violations", 0),
                    critical=meta.get("critical", 0),
                    high=meta.get("high", 0),
                    error_message=meta.get("error_message"),
                ))
        return items

    async def delete_scan(self, scan_id: str) -> bool:
        """Delete a scan and its result. Returns True if found."""
        existed = await self.redis.delete(
            f"{_PREFIX}{scan_id}:meta",
            f"{_PREFIX}{scan_id}:result",
        )
        await self.redis.lrem(_LIST_KEY, 0, scan_id)
        return existed > 0
