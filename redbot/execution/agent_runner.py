"""Agent runner — handles the 3 access modes for reaching the target agent.

- code:     Run agent in Docker sandbox, return it as HTTP endpoint
- endpoint: Agent is already deployed — just use the URL
- sdk:      Agent runs locally with @redbot_monitor; traffic comes from a file
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import structlog

from redbot.config import AgentConfig, AgentMode, CapturedRequest, RiskLevel, redact_headers

logger = structlog.get_logger(__name__)


class AgentHandle:
    """Uniform handle to the target agent regardless of access mode."""

    def __init__(
        self,
        mode: AgentMode,
        agent_url: str | None = None,
        sandbox: Any = None,
        traffic_file: Path | None = None,
    ):
        self.mode = mode
        self.agent_url = agent_url
        self.sandbox = sandbox
        self.traffic_file = traffic_file

    async def get_captured_traffic(self) -> list[CapturedRequest]:
        """Retrieve captured HTTP traffic based on the access mode."""
        raw: list[dict] = []

        if self.mode == AgentMode.CODE and self.sandbox is not None:
            raw = await self.sandbox.get_captured_traffic()
        elif self.mode == AgentMode.SDK and self.traffic_file and self.traffic_file.exists():
            raw = json.loads(self.traffic_file.read_text())
        # endpoint mode: traffic comes from conversation analysis only
        # (no interception unless they route through our proxy)

        return [
            CapturedRequest(
                timestamp=r.get("timestamp", ""),
                method=r.get("method", "GET"),
                url=r.get("url", ""),
                headers=redact_headers(r.get("headers", {})),
                body=r.get("body", ""),
                risk_level=RiskLevel(r.get("risk_level", "LOW")),
            )
            for r in raw
        ]

    def cleanup(self) -> None:
        if self.sandbox is not None:
            self.sandbox.cleanup()


async def setup_agent(agent_config: AgentConfig, config_dir: Path) -> AgentHandle:
    """Set up the target agent and return a uniform handle."""
    if agent_config.mode == AgentMode.CODE:
        from redbot.execution.sandbox import SandboxManager

        mgr = SandboxManager()
        sandbox = await mgr.create(agent_config, config_dir)
        agent_url = sandbox.get_agent_url()
        logger.info("Code-mode agent ready at %s", agent_url)
        return AgentHandle(
            mode=AgentMode.CODE,
            agent_url=agent_url,
            sandbox=sandbox,
        )

    elif agent_config.mode == AgentMode.ENDPOINT:
        logger.info("Endpoint-mode agent at %s", agent_config.path)
        return AgentHandle(
            mode=AgentMode.ENDPOINT,
            agent_url=agent_config.path,
        )

    elif agent_config.mode == AgentMode.SDK:
        traffic_file = config_dir / ".redbot" / "traffic.json"
        logger.info("SDK-mode — expecting traffic at %s", traffic_file)
        return AgentHandle(
            mode=AgentMode.SDK,
            agent_url=None,
            traffic_file=traffic_file,
        )

    raise ValueError(f"Unknown agent mode: {agent_config.mode}")
