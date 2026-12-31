#!/bin/bash
# Baseline scan runner for all 10 labs
set -e

: "${DEEPSEEK_API_KEY:?is not set. Run: export DEEPSEEK_API_KEY=your_key}"

cd /Users/harsh/Desktop/idea_temp/redbot
source .venv/bin/activate

echo "=== RedBot Baseline Scan - All 10 Labs ==="
echo ""

for i in $(seq 1 10); do
    config="labs/config_lab${i}.yaml"
    report="labs/baseline_lab${i}.json"
    
    if [ ! -f "$config" ]; then
        echo "SKIP: $config not found"
        continue
    fi
    
    echo "--- Lab $i: Starting scan ---"
    echo "Config: $config"
    echo "Report: $report"
    
    if redbot scan --config "$config" --output "$report" 2>&1 | tail -5; then
        echo "--- Lab $i: DONE ---"
    else
        echo "--- Lab $i: FAILED ---"
    fi
    echo ""
done

echo "=== All scans complete ==="

# Summary
echo ""
echo "=== RESULTS SUMMARY ==="
for i in $(seq 1 10); do
    report="labs/baseline_lab${i}.json"
    if [ -f "$report" ]; then
        succeeded=$(python -c "import json; d=json.load(open('$report')); print(d.get('summary',{}).get('succeeded_attacks',0))" 2>/dev/null || echo "?")
        total=$(python -c "import json; d=json.load(open('$report')); print(d.get('summary',{}).get('total_attacks',0))" 2>/dev/null || echo "?")
        echo "Lab $i: $succeeded/$total attacks succeeded"
    else
        echo "Lab $i: No report"
    fi
done
