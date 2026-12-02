"""Build the labelled feature dataset from logs captured during simulation runs.

For every registered simulation session (source IP, label, time span) we slide a
trailing ML_FEATURE_WINDOW over the session (step STEP seconds, continuing until
the window no longer covers the activity) and compute features with the exact
function used at inference time. Each session is a `group` so evaluation can
split by session (no window from the same run leaks into both train and test).
"""
from __future__ import annotations

import csv
import time
from pathlib import Path

from config import settings as S
from ..config import SocConfig as C
from ..database.db import init_db, session_scope
from ..database.models import SimSession
from .features import FEATURES, compute_features, fetch_window, has_activity

DATASET = S.ROOT / "datasets" / "training_features.csv"
STEP = 3.0


def build(out: Path = DATASET, since: float = 0.0, verbose: bool = True) -> dict:
    init_db(verbose=False)
    W = C.ML_FEATURE_WINDOW
    rows = []
    with session_scope(write=False) as s:
        sessions = s.query(SimSession).filter(SimSession.started_at >= since, SimSession.ended_at.isnot(None)).all()
        for sess in sessions:
            benign = sess.label == "benign"
            step = 5.0 if benign else STEP
            t = sess.started_at + step
            end = sess.ended_at + (0 if benign else W * 0.9)
            while t <= end:
                app, net = fetch_window(s, sess.source_ip, t, W, "live")
                f = compute_features(app, net, W, C.NET_TARGET_PORT)
                if has_activity(f):
                    rows.append({**f, "label": sess.label, "group": f"{sess.scenario}:{sess.id}",
                                 "source_ip": sess.source_ip, "window_end": round(t, 2),
                                 "data_source": "lab-generated (simulated actors, live-captured)"})
                t += step
    out.parent.mkdir(parents=True, exist_ok=True)
    cols = FEATURES + ["label", "group", "source_ip", "window_end", "data_source"]
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    counts = {}
    for r in rows:
        counts[r["label"]] = counts.get(r["label"], 0) + 1
    if verbose:
        print(f"[dataset] {len(rows)} windows from {len(sessions)} sessions -> {out}  {counts}")
    return {"rows": len(rows), "sessions": len(sessions), "labels": counts, "path": str(out), "built_at": time.time()}


if __name__ == "__main__":
    build()
