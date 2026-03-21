"""API-specific Pydantic models for the RedBot web dashboard."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ScanStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanRequest(BaseModel):
    """Request to start a new scan."""
    name: str = Field(default="", max_length=200)
    config_yaml: str = Field(..., min_length=10, max_length=50000)


class ScanListItem(BaseModel):
    """Summary of a scan for the list view."""
    id: str
    name: str
    status: ScanStatus
    created_at: str
    completed_at: str | None = None
    total_attacks: int = 0
    succeeded_attacks: int = 0
    total_violations: int = 0
    critical: int = 0
    high: int = 0
    error_message: str | None = None


class ConfigTemplate(BaseModel):
    """A pre-built config template."""
    id: str
    name: str
    domain: str
    description: str
    yaml_content: str


class WSEvent(BaseModel):
    """WebSocket event pushed to the client."""
    type: str  # status, attack_start, attack_done, scan_complete, scan_error
    data: dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class AuthRequest(BaseModel):
    """API key validation request."""
    api_key: str


class ValidateRequest(BaseModel):
    """Config validation request."""
    config_yaml: str


class ConverterInfo(BaseModel):
    """Metadata about a prompt converter."""
    name: str
    category: str
    description: str


class StrategyInfo(BaseModel):
    """Metadata about an attack strategy."""
    name: str
    description: str
