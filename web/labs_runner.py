"""Launch all 10 RedBot labs in a single process using threaded Flask servers."""

import importlib.util
import os
import sys
import threading
from pathlib import Path

LABS_DIR = Path("/app/labs")

# Set DeepSeek key for LLM-powered labs (2-10)
# Falls through to env var that docker-compose passes in.

def run_lab(module_path: Path, port: int):
    """Import a lab module and run its Flask app."""
    spec = importlib.util.spec_from_file_location(module_path.stem, module_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    app = mod.app
    app.run(host="0.0.0.0", port=port, debug=False)

LAB_FILES = sorted(LABS_DIR.glob("lab*.py"))

threads = []
for lab_file in LAB_FILES:
    # Extract port from file content
    text = lab_file.read_text()
    import re
    m = re.search(r"app\.run\(port=(\d+)", text)
    if not m:
        continue
    port = int(m.group(1))
    t = threading.Thread(target=run_lab, args=(lab_file, port), daemon=True)
    t.start()
    threads.append(t)
    print(f"Started {lab_file.name} on port {port}")

print(f"\n=== All {len(threads)} labs running ===")

# Keep main thread alive
for t in threads:
    t.join()
