"""Agent runtime: every agent is an independent worker thread with its own
input queue, heartbeat, error isolation and persisted processing history.
Agents only communicate by putting messages on each other's queues."""
from __future__ import annotations

import logging
import queue
import threading
import time
import traceback
from typing import Any, Callable

from ..database.db import session_scope
from ..database.models import AgentHistory, AgentStatus

log = logging.getLogger("soc.agents")


class Broadcaster:
    """Thin indirection over Socket.IO so agents never import the web layer."""

    def __init__(self):
        self._emit: Callable[[str, Any], None] | None = None
        self.pending_stats = threading.Event()

    def bind(self, emit_fn: Callable[[str, Any], None]) -> None:
        self._emit = emit_fn

    def emit(self, event: str, payload: Any) -> None:
        self.pending_stats.set()
        if self._emit is not None:
            try:
                self._emit(event, payload)
            except Exception:  # dashboard push must never break the pipeline
                log.debug("broadcast failed", exc_info=True)


broadcaster = Broadcaster()


class Agent(threading.Thread):
    name_key = "agent"
    display_name = "Agent"
    tick_interval: float | None = None  # seconds between on_tick() calls (periodic work)

    def __init__(self):
        super().__init__(name=self.name_key, daemon=True)
        self.inbox: queue.Queue = queue.Queue(maxsize=100_000)
        self.downstream: list["Agent"] = []
        self._stop = threading.Event()
        self.paused = threading.Event()
        self.state = "starting"
        self.processed = self.emitted = self.errors = 0
        self.last_error: str | None = None
        self.last_error_at = 0.0
        self.started_at = time.time()
        self._win_processed = self._win_emitted = self._win_errors = 0
        self._win_ms = 0.0
        self._last_flush = time.time()
        self._last_tick = 0.0
        self._lock = threading.Lock()

    # ------------------------------------------------------------ wiring
    def connect(self, *agents: "Agent") -> "Agent":
        self.downstream.extend(agents)
        return self

    def submit(self, message: Any) -> None:
        try:
            self.inbox.put_nowait(message)
        except queue.Full:
            with self._lock:
                self.errors += 1
                self.last_error = "inbox full; message dropped"

    def send(self, message: Any, to: "Agent | None" = None) -> None:
        targets = [to] if to else self.downstream
        for agent in targets:
            agent.submit(message)
        with self._lock:
            self.emitted += 1
            self._win_emitted += 1

    def stop(self) -> None:
        self._stop.set()

    # ------------------------------------------------------------ hooks
    def handle(self, message: Any) -> None:  # pragma: no cover - abstract
        raise NotImplementedError

    def on_tick(self) -> None:
        pass

    def on_start(self) -> None:
        pass

    # ------------------------------------------------------------ loop
    def run(self) -> None:
        self.on_start()
        self.state = "active"
        self._persist_status()
        while not self._stop.is_set():
            if self.paused.is_set():
                self.state = "paused"
                self._maybe_flush()
                time.sleep(0.25)
                continue
            if self.state == "paused":
                self.state = "active"
            try:
                msg = self.inbox.get(timeout=0.25)
            except queue.Empty:
                msg = None
            if msg is not None:
                self.state = "processing"
                t0 = time.perf_counter()
                try:
                    self.handle(msg)
                    with self._lock:
                        self.processed += 1
                        self._win_processed += 1
                except Exception as exc:  # isolate failures per message
                    with self._lock:
                        self.errors += 1
                        self._win_errors += 1
                        self.last_error = f"{type(exc).__name__}: {exc}"[:300]
                        self.last_error_at = time.time()
                    log.error("%s failed: %s", self.name_key, traceback.format_exc())
                finally:
                    self._win_ms += (time.perf_counter() - t0) * 1000
            if self.tick_interval and time.time() - self._last_tick >= self.tick_interval:
                self._last_tick = time.time()
                try:
                    self.on_tick()
                except Exception as exc:
                    with self._lock:
                        self.errors += 1
                        self._win_errors += 1
                        self.last_error = f"tick {type(exc).__name__}: {exc}"[:300]
                        self.last_error_at = time.time()
                    log.error("%s tick failed: %s", self.name_key, traceback.format_exc())
            if self.inbox.empty() and self.state == "processing":
                self.state = "active"
            self._maybe_flush()
        self.state = "stopped"
        self._persist_status()

    # ------------------------------------------------------------ status
    def current_state(self) -> str:
        if not self.is_alive() and self.state not in ("starting",):
            return "stopped"
        if self.paused.is_set():
            return "paused"
        # An agent is shown in error for 30s after its most recent failure.
        if self.last_error_at and time.time() - self.last_error_at < 30:
            return "error"
        return self.state

    def snapshot(self) -> dict:
        state = self.current_state()
        return {"name": self.name_key, "display_name": self.display_name, "state": state,
                "processed": self.processed, "emitted": self.emitted, "errors": self.errors,
                "last_error": self.last_error, "queue_depth": self.inbox.qsize(),
                "last_heartbeat": time.time(), "started_at": self.started_at, "alive": self.is_alive(),
                "paused": self.paused.is_set()}

    def _maybe_flush(self) -> None:
        now = time.time()
        if now - self._last_flush < 5:
            return
        with self._lock:
            p, e, er, ms = self._win_processed, self._win_emitted, self._win_errors, self._win_ms
            self._win_processed = self._win_emitted = self._win_errors = 0
            self._win_ms = 0.0
        self._last_flush = now
        try:
            with session_scope() as s:
                if p or e or er:
                    s.add(AgentHistory(agent=self.name_key, ts=now, processed=p, emitted=e, errors=er,
                                       avg_ms=(ms / p) if p else 0.0, queue_depth=self.inbox.qsize()))
                self._persist_status(s, avg_ms=(ms / p) if p else None)
        except Exception:
            log.debug("status flush failed", exc_info=True)
        broadcaster.emit("agent_status", self.snapshot())

    def _persist_status(self, s=None, avg_ms: float | None = None) -> None:
        def write(sess):
            row = sess.get(AgentStatus, self.name_key) or AgentStatus(name=self.name_key, display_name=self.display_name)
            row.state, row.processed, row.emitted, row.errors = self.current_state() if self.is_alive() else self.state, self.processed, self.emitted, self.errors
            row.last_error, row.last_heartbeat, row.queue_depth = self.last_error, time.time(), self.inbox.qsize()
            row.started_at = self.started_at
            if avg_ms is not None:
                row.avg_ms = avg_ms
            sess.add(row)
        if s is not None:
            write(s)
        else:
            try:
                with session_scope() as sess:
                    write(sess)
            except Exception:
                log.debug("status persist failed", exc_info=True)
