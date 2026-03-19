# RedBot Web Dashboard

Full-featured web UI for running RedBot AI agent red teaming scans.

## Quick Start

```bash
cd web
cp .env.example .env
# Edit .env — set REDBOT_API_KEY and DEEPSEEK_API_KEY
chmod +x deploy.sh
./deploy.sh
```

Open `http://<your-ip>:8080` and enter your API key.

## Architecture

```
[Nginx :8080] → /      → [React SPA]
              → /api/  → [FastAPI :8000]
                          ↕ WebSocket (live progress)
                          → RedBotEngine (async)
                          → Redis (scan storage)
              → internal → [Demo Agent :9000]
```

## Services

| Service      | Port | Description                        |
|-------------|------|------------------------------------|
| Nginx       | 8080 | Reverse proxy + WebSocket upgrade  |
| Backend     | 8000 | FastAPI + RedBot engine            |
| Frontend    | 80   | React SPA (internal to Docker)     |
| Demo Agent  | 9000 | Deliberately vulnerable chatbot    |
| Redis       | 6379 | Scan storage (24h TTL)             |

## API Endpoints

All `/api/*` routes require `Authorization: Bearer <API_KEY>` except `/api/health`.

- `GET /api/health` — Health check
- `POST /api/auth` — Validate API key
- `POST /api/scans` — Start a new scan
- `GET /api/scans` — List all scans
- `GET /api/scans/{id}` — Full scan result
- `GET /api/scans/{id}/html` — HTML report
- `GET /api/scans/{id}/sarif` — SARIF report
- `DELETE /api/scans/{id}` — Delete scan
- `WS /api/scans/{id}/ws?token=<key>` — Live progress
- `GET /api/config/templates` — Example configs
- `POST /api/config/validate` — Validate config

## Environment Variables

| Variable            | Default            | Description                |
|--------------------|--------------------|----------------------------|
| REDBOT_API_KEY     | redbot-demo-key    | Dashboard auth key         |
| DEEPSEEK_API_KEY   | (required)         | LLM API key                |
| MAX_CONCURRENT_SCANS | 3                | Max parallel scans         |
| SCAN_TTL_SECONDS   | 86400              | Result auto-cleanup (24h)  |
