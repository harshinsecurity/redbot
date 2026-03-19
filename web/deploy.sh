#!/usr/bin/env bash
# RedBot Web Dashboard — Deployment Script
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

echo "🔴 RedBot Web Dashboard — Deploy"
echo "================================="

# Check for .env
if [ ! -f .env ]; then
    echo "⚠  No .env file found. Creating from template..."
    cp .env.example .env
    echo "   Please edit web/.env with your real API keys, then re-run."
    exit 1
fi

# Build and start
echo "📦 Building containers..."
docker compose build

echo "🚀 Starting services..."
docker compose up -d

echo ""
echo "✅ RedBot Dashboard is running!"
echo ""
echo "   Dashboard: http://$(hostname -I 2>/dev/null | awk '{print $1}' || echo 'localhost'):8080"
echo "   Backend:   http://localhost:8000/api/health"
echo ""
echo "   Useful commands:"
echo "     docker compose logs -f          # follow all logs"
echo "     docker compose logs backend -f  # follow backend logs"
echo "     docker compose ps               # check container status"
echo "     docker compose down             # stop everything"
echo ""
