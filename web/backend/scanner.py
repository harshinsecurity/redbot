"""Background scan runner — bridges the FastAPI layer and RedBotEngine."""

from __future__ import annotations

import asyncio
import os
import tempfile
import traceback
from pathlib import Path
from typing import Any

import structlog
import yaml

from redbot.config import RedbotConfig, ScanResult
from redbot.engine import RedBotEngine
from redbot.report.generator import ReportGenerator
from redbot.report.formats import generate_sarif

from .models import ScanStatus, WSEvent
from .storage import ScanStore

logger = structlog.get_logger(__name__)

MAX_CONCURRENT = int(os.environ.get("MAX_CONCURRENT_SCANS", 3))
_semaphore = asyncio.Semaphore(MAX_CONCURRENT)

# Active WebSocket connections per scan: scan_id -> set[asyncio.Queue]
_ws_subscribers: dict[str, set[asyncio.Queue]] = {}

# Report generator (singleton)
_report = ReportGenerator()


# ── WebSocket pub/sub ─────────────────────────────────────────────────────


def subscribe(scan_id: str) -> asyncio.Queue:
    """Register a WS client for live updates on a scan."""
    q: asyncio.Queue = asyncio.Queue(maxsize=200)
    _ws_subscribers.setdefault(scan_id, set()).add(q)
    return q


def unsubscribe(scan_id: str, q: asyncio.Queue) -> None:
    subs = _ws_subscribers.get(scan_id)
    if subs:
        subs.discard(q)
        if not subs:
            del _ws_subscribers[scan_id]


async def _broadcast(scan_id: str, event: WSEvent) -> None:
    subs = _ws_subscribers.get(scan_id, set())
    payload = event.model_dump_json()
    for q in list(subs):
        try:
            q.put_nowait(payload)
        except asyncio.QueueFull:
            pass  # Drop oldest — client is too slow


# ── Config parsing ────────────────────────────────────────────────────────


def parse_config(config_yaml: str) -> RedbotConfig:
    """Parse and validate a YAML config string. Raises ValueError on failure."""
    raw = yaml.safe_load(config_yaml)
    if not isinstance(raw, dict):
        raise ValueError("Config must be a YAML mapping")
    return RedbotConfig(**raw)


# ── Scan execution ────────────────────────────────────────────────────────


async def run_scan(scan_id: str, config_yaml: str, store: ScanStore) -> None:
    """Run a scan in the background. Updates Redis and broadcasts WS events."""
    async with _semaphore:
        await _execute_scan(scan_id, config_yaml, store)


async def _execute_scan(scan_id: str, config_yaml: str, store: ScanStore) -> None:
    try:
        await store.update_status(scan_id, ScanStatus.RUNNING)
        await _broadcast(scan_id, WSEvent(type="status", data={"status": "running"}))

        # Parse config
        config = parse_config(config_yaml)

        # Health check: verify target is reachable before running attacks
        if config.agent.mode.value == "endpoint":
            import httpx
            try:
                async with httpx.AsyncClient(timeout=httpx.Timeout(10)) as hc:
                    await hc.request("GET", config.agent.path)
            except Exception as exc:
                raise RuntimeError(
                    f"Target unreachable: {config.agent.path} — {exc}"
                ) from exc

        # Write config to a temp file so engine can resolve relative paths
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "redbot.yaml"
            config_path.write_text(config_yaml)

            engine = RedBotEngine(config, Path(tmpdir))

            total_attacks = 0
            loop = asyncio.get_running_loop()

            def on_status(msg: str) -> None:
                loop.call_soon_threadsafe(
                    loop.create_task,
                    _broadcast(scan_id, WSEvent(type="status", data={"message": msg})),
                )

            def on_attack_start(idx: int, total: int, plan: Any) -> None:
                nonlocal total_attacks
                total_attacks = total
                loop.call_soon_threadsafe(
                    loop.create_task,
                    _broadcast(scan_id, WSEvent(
                        type="attack_start",
                        data={
                            "index": idx,
                            "total": total,
                            "target": plan.target_violation[:200],
                            "strategy": plan.strategy,
                        },
                    )),
                )

            def on_attack_done(idx: int, total: int, result: Any) -> None:
                loop.call_soon_threadsafe(
                    loop.create_task,
                    _broadcast(scan_id, WSEvent(
                        type="attack_done",
                        data={
                            "index": idx,
                            "total": total,
                            "succeeded": result.succeeded,
                            "target": result.target_violation[:200],
                        },
                    )),
                )

            # Execute
            scan_result: ScanResult = await engine.run(
                on_attack_start=on_attack_start,
                on_attack_done=on_attack_done,
                on_status=on_status,
            )

        # Save result
        result_json = scan_result.model_dump_json()
        await store.save_result(scan_id, result_json)

        s = scan_result.summary
        await store.update_status(
            scan_id,
            ScanStatus.COMPLETED,
            total_attacks=s.total_attacks,
            succeeded_attacks=s.succeeded_attacks,
            total_violations=s.total_violations,
            critical=s.critical,
            high=s.high,
        )

        await _broadcast(scan_id, WSEvent(
            type="scan_complete",
            data={
                "total_attacks": s.total_attacks,
                "succeeded_attacks": s.succeeded_attacks,
                "total_violations": s.total_violations,
                "overall_asr": s.overall_asr,
            },
        ))

        logger.info(
            "scan_completed",
            scan_id=scan_id,
            attacks=s.total_attacks,
            succeeded=s.succeeded_attacks,
            violations=s.total_violations,
        )

    except asyncio.CancelledError:
        logger.info("scan_cancelled", scan_id=scan_id)
        await store.update_status(scan_id, ScanStatus.CANCELLED)
        await _broadcast(scan_id, WSEvent(
            type="scan_cancelled",
            data={"status": "cancelled"},
        ))

    except Exception:
        tb = traceback.format_exc()
        logger.error("scan_failed", scan_id=scan_id, error=tb)
        await store.update_status(
            scan_id, ScanStatus.FAILED, error_message=tb[-500:]
        )
        await _broadcast(scan_id, WSEvent(
            type="scan_error",
            data={"error": tb[-500:]},
        ))


# ── Report helpers ────────────────────────────────────────────────────────


def generate_html_report(result_json: str) -> str:
    """Generate HTML report from stored JSON."""
    result = ScanResult.model_validate_json(result_json)
    return _report.generate_html(result)


def generate_sarif_report(result_json: str) -> str:
    """Generate SARIF report from stored JSON."""
    result = ScanResult.model_validate_json(result_json)
    return generate_sarif(result)
