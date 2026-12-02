"""Start the target app, the SOC platform (and optionally the mock n8n) in one terminal.

    python scripts/run_all.py            # Ctrl+C stops everything
    python scripts/run_all.py --mock-n8n

Run this terminal as Administrator (Windows) / with sudo (Linux/macOS) for live packet capture.
"""
import argparse
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mock-n8n", action="store_true")
    a = ap.parse_args()
    procs = [subprocess.Popen([sys.executable, "-m", "target_app.backend.app"], cwd=ROOT)]
    time.sleep(2)
    procs.append(subprocess.Popen([sys.executable, "-m", "soc_platform.backend.app"], cwd=ROOT))
    if a.mock_n8n:
        procs.append(subprocess.Popen([sys.executable, "scripts/mock_n8n.py"], cwd=ROOT))
    print("\nTaskFlow (target):  http://127.0.0.1:5001\nSentinel SOC:       http://127.0.0.1:5000\nCtrl+C to stop.\n")
    try:
        while all(p.poll() is None for p in procs):
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            p.terminate()
