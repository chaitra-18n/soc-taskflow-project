"""Sentinel SOC — cybersecurity monitoring platform (Flask + Flask-SocketIO).

Run:  python -m soc_platform.backend.app      (API + dashboard + agents on :5000)
Live packet capture needs Administrator/root (see README → Network capture).
"""
from __future__ import annotations

import logging
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    __package__ = "soc_platform.backend"

from flask import Flask, jsonify, request, send_from_directory, session
from flask_socketio import SocketIO, disconnect

from config import settings as S
from soc_platform.backend.api.auth import bp as auth_bp
from soc_platform.backend.api.routes import bp as api_bp
from soc_platform.backend.api.reports import bp as reports_bp
from soc_platform.backend.config import SocConfig
from soc_platform.backend.core.bus import broadcaster
from soc_platform.backend.core.pipeline import get_pipeline
from soc_platform.backend.database.db import init_db

socketio = SocketIO(async_mode="threading", cors_allowed_origins=[S.SOC_URL, "http://localhost:5173",
                                                                  "http://127.0.0.1:5173"])


def create_app(start_pipeline: bool = True, collectors: bool = True) -> Flask:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = Flask(__name__, static_folder=None)
    app.config.update(SECRET_KEY=SocConfig.SECRET_KEY, SESSION_COOKIE_NAME="sentinel_session",
                      SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_COOKIE_SECURE=S.env_bool("SOC_COOKIE_SECURE", False),
                      PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
                      MAX_CONTENT_LENGTH=(SocConfig.MAX_UPLOAD_MB + 1) * 1024 * 1024)
    init_db()
    app.register_blueprint(auth_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(reports_bp)
    socketio.init_app(app)

    @app.after_request
    def headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        resp.headers.setdefault("Content-Security-Policy",
                                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                                "font-src 'self' data:; script-src 'self'; connect-src 'self' ws: wss:; frame-ancestors 'none'")
        if request.path.startswith("/api/"):
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    @app.errorhandler(404)
    def nf(e):
        if request.path.startswith("/api/"):
            return jsonify(error="Not found"), 404
        return spa("")

    @app.errorhandler(Exception)
    def err(e):
        code = getattr(e, "code", 500)
        if isinstance(code, int) and code < 500:
            return jsonify(error=getattr(e, "description", "Bad request")), code
        logging.getLogger("soc.api").exception("API error")
        return jsonify(error="Internal server error"), 500

    @app.get("/api/health")
    def health():
        p = get_pipeline()
        return jsonify(status="ok", agents={a.name_key: a.current_state() for a in p.agents},
                       capture_mode=p.capture_mode, time=time.time())

    dist: Path = SocConfig.FRONTEND_DIST

    @app.get("/", defaults={"path": ""})
    @app.get("/<path:path>")
    def spa(path: str):
        if path.startswith("api/"):
            return jsonify(error="Not found"), 404
        if not dist.exists():
            return "Sentinel dashboard is not built. Run `npm install && npm run build` in soc_platform/frontend.", 503
        if path and (dist / path).is_file():
            return send_from_directory(dist, path)
        return send_from_directory(dist, "index.html")

    @socketio.on("connect")
    def on_connect(auth=None):
        if not session.get("user"):
            disconnect()
            return False
        return True

    broadcaster.bind(lambda event, payload: socketio.emit(event, payload))
    if start_pipeline:
        get_pipeline().start(collectors=collectors)
        threading.Thread(target=_stats_ticker, args=(app,), daemon=True, name="stats-ticker").start()
    return app


def _stats_ticker(app: Flask):
    """Push a fresh overview to dashboards at most every 2s when something changed."""
    from soc_platform.backend.api.routes import overview
    while True:
        broadcaster.pending_stats.wait(timeout=10)
        broadcaster.pending_stats.clear()
        try:
            with app.test_request_context():
                session["user"] = {"id": 0, "username": "system", "role": "analyst"}
                data = overview.__wrapped__().get_json()  # bypass login decorator (internal call)
            socketio.emit("stats", data)
        except Exception:
            logging.getLogger("soc").debug("stats tick failed", exc_info=True)
        time.sleep(2)


if __name__ == "__main__":
    application = create_app()
    print(f"[sentinel] SOC dashboard on http://{S.SOC_HOST}:{S.SOC_PORT}")
    socketio.run(application, host=S.SOC_BIND, port=S.SOC_PORT, allow_unsafe_werkzeug=True, use_reloader=False)
