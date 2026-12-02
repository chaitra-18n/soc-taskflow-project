"""Tails a JSON-Lines file (like a log shipper): resumes from a persisted byte
offset, survives truncation/rotation, and hands batches to a callback."""
from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from typing import Callable

from ..config import INSTANCE_DIR

log = logging.getLogger("soc.collectors")
STATE_FILE = INSTANCE_DIR / "collector_offsets.json"
_state_lock = threading.Lock()


def _load_offsets() -> dict:
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_offset(key: str, offset: int, inode: str) -> None:
    with _state_lock:
        data = _load_offsets()
        data[key] = {"offset": offset, "inode": inode}
        STATE_FILE.write_text(json.dumps(data), encoding="utf-8")


class JsonlTailer(threading.Thread):
    def __init__(self, name: str, path: Path, on_batch: Callable[[list[dict]], None], from_start: bool = False,
                 batch_size: int = 500, interval: float = 0.3):
        super().__init__(name=name, daemon=True)
        self.key, self.path, self.on_batch = name, Path(path), on_batch
        self.from_start, self.batch_size, self.interval = from_start, batch_size, interval
        self._stop = threading.Event()
        self.lines_read = self.parse_errors = 0
        self.last_read_at: float | None = None
        self.status = "waiting for file"

    def stop(self):
        self._stop.set()

    def run(self):
        saved = _load_offsets().get(self.key, {})
        offset = None
        while not self._stop.is_set():
            if not self.path.exists():
                self.status = "waiting for file"
                time.sleep(1)
                continue
            try:
                ident = f"{self.path.stat().st_ino}"
                size = self.path.stat().st_size
                if offset is None:
                    if saved.get("inode") == ident and saved.get("offset", 0) <= size:
                        offset = saved["offset"]
                    else:
                        offset = 0 if self.from_start else size
                if size < offset:  # truncated / rotated
                    offset = 0
                if size == offset:
                    self.status = "tailing"
                    time.sleep(self.interval)
                    continue
                with self.path.open("rb") as fh:
                    fh.seek(offset)
                    chunk = fh.read(4 * 1024 * 1024)
                last_nl = chunk.rfind(b"\n")
                if last_nl < 0:
                    time.sleep(self.interval)
                    continue
                complete = chunk[: last_nl + 1]
                records = []
                for raw in complete.splitlines():
                    if not raw.strip():
                        continue
                    try:
                        records.append(json.loads(raw))
                    except json.JSONDecodeError:
                        self.parse_errors += 1
                for i in range(0, len(records), self.batch_size):
                    self.on_batch(records[i:i + self.batch_size])
                offset += len(complete)
                self.lines_read += len(records)
                self.last_read_at = time.time()
                self.status = "tailing"
                _save_offset(self.key, offset, ident)
            except Exception as exc:
                self.status = f"error: {type(exc).__name__}"
                log.exception("tailer %s failed", self.key)
                time.sleep(1)

    def info(self) -> dict:
        return {"name": self.key, "path": str(self.path), "status": self.status, "lines_read": self.lines_read,
                "parse_errors": self.parse_errors, "last_read_at": self.last_read_at, "alive": self.is_alive()}
