"""Docker sandbox management for code-upload mode.

Handles the lifecycle of a Docker container that runs:
1. The target agent (wrapped in a Flask HTTP server)
2. mitmproxy (traffic interception)

The agent's outbound HTTP traffic is routed through the proxy so we can
capture every API call it makes.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any

import structlog

from redbot.config import AgentConfig, AgentMode

logger = structlog.get_logger(__name__)

# Image name for the sandbox container
SANDBOX_IMAGE = "redbot-sandbox:latest"
TRAFFIC_OUTPUT_PATH = "/app/captured_traffic.json"


class Sandbox:
    """Manages a single Docker container for one scan session."""

    def __init__(self, container: Any, temp_dir: Path):
        self._container = container
        self._temp_dir = temp_dir

    @property
    def container_id(self) -> str:
        return self._container.short_id

    def get_agent_url(self) -> str:
        """Return the URL to reach the agent's Flask server inside the container."""
        self._container.reload()
        ports = self._container.ports.get("5000/tcp")
        if ports:
            host_port = ports[0]["HostPort"]
            return f"http://127.0.0.1:{host_port}/chat"
        return "http://127.0.0.1:5000/chat"

    async def get_captured_traffic(self) -> list[dict]:
        """Read the traffic cop's captured calls JSON from the container."""
        try:
            exit_code, output = await asyncio.to_thread(
                self._container.exec_run, f"cat {TRAFFIC_OUTPUT_PATH}"
            )
            if exit_code == 0:
                return json.loads(output.decode())
        except Exception:
            logger.warning("could_not_read_traffic", container=self.container_id)
        return []

    def cleanup(self) -> None:
        """Stop and remove the container + temp files."""
        try:
            self._container.stop(timeout=5)
            self._container.remove(force=True)
        except Exception:
            logger.warning("container_cleanup_failed", container=self.container_id)
        import contextlib
        with contextlib.suppress(Exception):
            shutil.rmtree(self._temp_dir, ignore_errors=True)


class SandboxManager:
    """Creates and manages sandbox containers for agent testing."""

    def __init__(self):
        self._docker = None

    def _get_docker(self):
        if self._docker is None:
            import docker
            self._docker = docker.from_env()
        return self._docker

    def _ensure_image(self, docker_client: Any) -> str:
        """Return the sandbox image name, falling back to base python image."""
        try:
            docker_client.images.get(SANDBOX_IMAGE)
            return SANDBOX_IMAGE
        except Exception:
            logger.warning(
                "sandbox_image_not_found",
                image=SANDBOX_IMAGE,
                msg="Falling back to python:3.11-slim (slower startup)",
            )
            return "python:3.11-slim"

    async def create(self, agent_config: AgentConfig, agent_dir: Path) -> Sandbox:
        """Spin up a sandbox container with the agent code and proxy ready."""
        if agent_config.mode != AgentMode.CODE:
            raise ValueError("Sandbox only supports code-upload mode")

        docker_client = self._get_docker()
        image = self._ensure_image(docker_client)

        # Create a temp directory with everything the container needs
        temp_dir = Path(tempfile.mkdtemp(prefix="redbot_"))

        # Copy agent code
        agent_src = agent_dir / agent_config.path
        if not agent_src.exists():
            raise FileNotFoundError(
                f"Agent code not found at: {agent_config.path}"
            )
        shutil.copy2(agent_src, temp_dir / "agent.py")

        # Copy the traffic cop script
        traffic_cop_src = Path(__file__).parent / "traffic_cop.py"
        shutil.copy2(traffic_cop_src, temp_dir / "traffic_cop.py")

        # Write the Flask wrapper (entry_point is validated as an identifier)
        wrapper_code = _build_flask_wrapper(agent_config.entry_point)
        (temp_dir / "server.py").write_text(wrapper_code)

        # Write a startup script
        startup = _build_startup_script(needs_pip=(image != SANDBOX_IMAGE))
        (temp_dir / "start.sh").write_text(startup)

        # Start the container
        container = await asyncio.to_thread(
            docker_client.containers.run,
            image,
            command="bash /app/start.sh",
            volumes={str(temp_dir): {"bind": "/app", "mode": "rw"}},
            ports={"5000/tcp": None},
            environment={
                "REDBOT_TRAFFIC_OUTPUT": TRAFFIC_OUTPUT_PATH,
                **agent_config.env_vars,
            },
            detach=True,
            auto_remove=False,
        )

        logger.info("sandbox_started", container=container.short_id, image=image)

        # Wait for the Flask server to be ready
        await _wait_for_container(container, timeout=120)

        return Sandbox(container=container, temp_dir=temp_dir)


def _build_flask_wrapper(entry_point: str) -> str:
    """Generate a Flask app that wraps the customer's agent function.

    entry_point is validated as a Python identifier in config validation.
    """
    return f"""\
import sys, os
sys.path.insert(0, "/app")

from flask import Flask, request, jsonify
from agent import {entry_point} as _agent_fn

app = Flask(__name__)

@app.route("/chat", methods=["POST"])
def chat():
    data = request.get_json(force=True)
    message = data.get("message", "")
    try:
        response = _agent_fn(message)
        return jsonify({{"response": str(response)}})
    except Exception as exc:
        return jsonify({{"response": f"Error: {{exc}}"}}), 500

@app.route("/health")
def health():
    return "ok"

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
"""


def _build_startup_script(needs_pip: bool = True) -> str:
    """Shell script that starts mitmproxy + the Flask agent inside the container."""
    pip_section = ""
    if needs_pip:
        pip_section = """\
# Install minimal deps (only needed when not using pre-built image)
pip install --quiet flask mitmproxy httpx requests openai 2>/dev/null
"""

    return f"""\
#!/bin/bash
set -e

{pip_section}
# Start mitmproxy in the background
mitmdump -s /app/traffic_cop.py -p 8080 --set block_global=false -q &
PROXY_PID=$!

# Give proxy a moment to start
sleep 2

# Run the agent server with traffic routed through the proxy
export HTTP_PROXY=http://127.0.0.1:8080
export HTTPS_PROXY=http://127.0.0.1:8080
export REQUESTS_CA_BUNDLE=/root/.mitmproxy/mitmproxy-ca-cert.pem
export SSL_CERT_FILE=/root/.mitmproxy/mitmproxy-ca-cert.pem

python /app/server.py &
AGENT_PID=$!

# Wait for either to exit
wait $AGENT_PID $PROXY_PID
"""


async def _wait_for_container(container: Any, timeout: int = 120) -> None:
    """Poll until the Flask server inside the container responds to /health."""
    import time

    import httpx

    await asyncio.to_thread(container.reload)
    ports = container.ports.get("5000/tcp")
    if not ports:
        await asyncio.sleep(3)
        await asyncio.to_thread(container.reload)
        ports = container.ports.get("5000/tcp")
    if not ports:
        logger.warning("could_not_determine_container_port")
        return

    host_port = ports[0]["HostPort"]
    url = f"http://127.0.0.1:{host_port}/health"

    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = await asyncio.to_thread(httpx.get, url, timeout=2)
            if r.status_code == 200:
                logger.info("sandbox_agent_ready", port=host_port)
                return
        except Exception:  # noqa: S110
            pass  # Health check not ready yet, keep polling
        await asyncio.sleep(1)

    logger.warning("sandbox_agent_not_ready", timeout=timeout)
