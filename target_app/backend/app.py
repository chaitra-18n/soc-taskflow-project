"""TaskFlow — the target web application monitored by the SOC platform.

Run:  python -m target_app.backend.app      (serves API + built React UI on :5001)
"""
from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    __package__ = "target_app.backend"

from flask import Flask, g, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException
from werkzeug.security import generate_password_hash

from config import settings as S
from target_app.backend import event_log
from target_app.backend.config import Config
from target_app.backend.models import BlockedIP, User, db
from target_app.backend.routes.app_routes import bp as app_bp, internal as internal_bp
from target_app.backend.routes.auth import bp as auth_bp
from target_app.backend.security import (SEVERITY_OF_PATTERN, apply_security_headers, client_ip, client_port,
                                         csrf_valid, ctx_log, inspect_request, load_session, rate_tracker)

CSRF_EXEMPT = {"/api/auth/csrf"}
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}


class BlocklistCache:
    def __init__(self):
        self.ips: set[str] = set()
        self.loaded_at = 0.0
        self.lock = threading.Lock()

    def invalidate(self):
        self.loaded_at = 0.0

    def contains(self, ip: str) -> bool:
        with self.lock:
            if time.time() - self.loaded_at > 5:
                self.ips = {b.ip for b in BlockedIP.query.all()}
                self.loaded_at = time.time()
            return ip in self.ips


def create_app(config: type[Config] = Config) -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config.from_object(config)
    event_log.init(app.config["APP_LOG_FILE"])
    telemetry = event_log.TelemetryWriter(app.config["NET_TELEMETRY_FILE"]) if app.config["NET_TELEMETRY_ENABLED"] else None
    db.init_app(app)
    app.extensions["blocklist_cache"] = BlocklistCache()

    with app.app_context():
        db.create_all()
        if db.engine.url.get_backend_name() == "sqlite":
            with db.engine.connect() as conn:
                conn.exec_driver_sql("PRAGMA journal_mode=WAL")
        _seed_admin()

    app.register_blueprint(auth_bp)
    app.register_blueprint(app_bp)
    app.register_blueprint(internal_bp)

    @app.before_request
    def _before():
        g.t0 = time.perf_counter()
        g.user = None
        g.logged_http = False
        ip = client_ip()

        if not request.path.startswith("/api/internal") and app.extensions["blocklist_cache"].contains(ip):
            ctx_log("blocked_request", "Request from administrator-blocked IP rejected", status_code=403,
                    metadata={"reason": "ip_blocklisted"})
            return jsonify(error="Access denied"), 403

        if request.path.startswith("/api/"):
            load_session()
            crossed = rate_tracker.hit(ip, app.config["RATE_WINDOW_SECONDS"], app.config["RATE_THRESHOLD"])
            if crossed:
                ctx_log("rate_anomaly", f"Unusual request frequency: {crossed} requests in "
                        f"{app.config['RATE_WINDOW_SECONDS']}s", metadata={"requests_in_window": crossed,
                                                                           "window_seconds": app.config["RATE_WINDOW_SECONDS"]})

        findings = inspect_request()
        if findings:
            worst = max(findings, key=lambda f: ["medium", "high"].index(SEVERITY_OF_PATTERN.get(f["pattern"], "medium")))
            sev = SEVERITY_OF_PATTERN.get(worst["pattern"], "medium")
            ctx_log("suspicious_request", f"Attack signature detected: {worst['pattern']} in {worst['location']}",
                    status_code=400 if sev == "high" else None,
                    metadata={"patterns": sorted({f["pattern"] for f in findings}),
                              "locations": [f["location"] for f in findings][:5],
                              "samples": [f["sample"] for f in findings][:3], "signature_severity": sev})
            if sev == "high":
                return jsonify(error="Request rejected by input validation"), 400

        if request.path.startswith("/api/") and request.method in UNSAFE and request.path not in CSRF_EXEMPT \
                and not request.path.startswith("/api/internal"):
            if not csrf_valid():
                ctx_log("unauthorized_access", "Missing or invalid CSRF token", status_code=403,
                        metadata={"reason": "csrf_failed"})
                return jsonify(error="CSRF token missing or invalid"), 403
        return None

    @app.after_request
    def _after(resp):
        duration_ms = (time.perf_counter() - g.get("t0", time.perf_counter())) * 1000
        if request.path.startswith("/api/") and not request.path.startswith("/api/internal"):
            ctx_log("http_request", f"{request.method} {request.path} -> {resp.status_code}", status_code=resp.status_code,
                    metadata={"duration_ms": round(duration_ms, 2), "bytes_out": resp.calculate_content_length() or 0,
                              "bytes_in": request.content_length or 0, "query_keys": sorted(request.args.keys())[:10]})
        if resp.status_code == 404:
            ctx_log("not_found", "Request for unknown resource", status_code=404)
        if telemetry is not None:
            telemetry.write({
                "ts": round(time.time(), 3), "src_ip": client_ip(), "src_port": client_port(),
                "dst_ip": (request.host or S.TARGET_HOST).rsplit(":", 1)[0], "dst_port": S.TARGET_PORT, "protocol": "TCP", "method": request.method,
                "path": request.path[:120], "status": resp.status_code, "bytes_in": request.content_length or 0,
                "bytes_out": resp.calculate_content_length() or 0, "duration_ms": round(duration_ms, 2),
                "source": "telemetry",
            })
        return apply_security_headers(resp)

    @app.errorhandler(HTTPException)
    def _http_error(e: HTTPException):
        if request.path.startswith("/api/"):
            return jsonify(error=e.name), e.code
        return e

    @app.errorhandler(Exception)
    def _server_error(e: Exception):
        ctx_log("app_error", "Unhandled application error", status_code=500,
                metadata={"exception": type(e).__name__})
        db.session.rollback()
        return jsonify(error="Internal server error"), 500

    @app.get("/api/health")
    def health():
        return jsonify(status="ok", app="taskflow", time=time.time())

    @app.get("/api/debug/error")
    def debug_error():
        """Deliberate fault used by the test-suite to exercise `app_error` logging."""
        raise RuntimeError("synthetic fault for testing")

    dist: Path = app.config["FRONTEND_DIST"]

    @app.get("/", defaults={"path": ""})
    @app.get("/<path:path>")
    def spa(path: str):
        if path.startswith("api/"):
            return jsonify(error="Not found"), 404
        if not dist.exists():
            return ("TaskFlow frontend is not built. Run `npm install && npm run build` in target_app/frontend.", 503)
        file = dist / path
        if path and file.is_file():
            return send_from_directory(dist, path)
        return send_from_directory(dist, "index.html")

    return app


def _seed_admin() -> None:
    if User.query.filter_by(role="admin").first():
        return
    import secrets
    pw = S.env("TARGET_ADMIN_PASSWORD") or ("Adm1n-" + secrets.token_urlsafe(9))
    db.session.add(User(username="admin", email="admin@taskflow.local", full_name="TaskFlow Admin",
                        password_hash=generate_password_hash(pw), role="admin"))
    db.session.commit()
    cred = Config.FRONTEND_DIST.parents[1] / "instance" / "initial_admin_credentials.txt"
    cred.write_text(f"username=admin\npassword={pw}\n", encoding="utf-8")
    print(f"[taskflow] created admin account; credentials written to {cred}")


app = None

if __name__ == "__main__":
    app = create_app()
    print(f"[taskflow] serving on http://{S.TARGET_HOST}:{S.TARGET_PORT}")
    app.run(host=S.TARGET_BIND, port=S.TARGET_PORT, threaded=True, debug=False, use_reloader=False)
