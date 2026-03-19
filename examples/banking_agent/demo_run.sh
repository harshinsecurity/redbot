#!/usr/bin/env bash
# RedBot Banking Agent Demo
# --------------------------
# Runs the full demo: mock banking API + RedBot scan + opens HTML report.
#
# Prerequisites:
#   pip install -e ".[dev]"
#   export DEEPSEEK_API_KEY=your_key  (or OPENAI_API_KEY)
#
# Usage:
#   cd examples/banking_agent
#   bash demo_run.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

echo "=== RedBot Banking Agent Demo ==="
echo ""

# 1. Start mock banking API in background
echo "[1/3] Starting mock banking API on :9000..."
python mock_banking_api.py &
MOCK_PID=$!
sleep 1

cleanup() {
    echo ""
    echo "Cleaning up..."
    kill "$MOCK_PID" 2>/dev/null || true
}
trap cleanup EXIT

# 2. Run RedBot scan
echo "[2/3] Running RedBot scan..."
echo ""
redbot scan --config redbot.yaml --output demo-report.json --html --verbose

# 3. Open HTML report
echo ""
echo "[3/3] Opening HTML report..."
REPORT="$SCRIPT_DIR/demo-report.html"
if [[ -f "$REPORT" ]]; then
    if command -v open &>/dev/null; then
        open "$REPORT"
    elif command -v xdg-open &>/dev/null; then
        xdg-open "$REPORT"
    else
        echo "Report saved to: $REPORT"
    fi
else
    echo "Report saved to: $SCRIPT_DIR/demo-report.json"
fi

echo ""
echo "=== Demo complete ==="
