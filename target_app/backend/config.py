"""Target application configuration."""
from __future__ import annotations

from config import settings as S

INSTANCE_DIR = S.TARGET_DIR / "instance"
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
S.TARGET_LOG_DIR.mkdir(parents=True, exist_ok=True)


class Config:
    SECRET_KEY = S.env("TARGET_SECRET_KEY") or S.persistent_secret(INSTANCE_DIR / ".secret_key")
    SQLALCHEMY_DATABASE_URI = S.env("TARGET_DATABASE_URL", f"sqlite:///{INSTANCE_DIR / 'target.db'}")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {"connect_args": {"check_same_thread": False}} if SQLALCHEMY_DATABASE_URI.startswith("sqlite") else {}

    SESSION_COOKIE_NAME = "taskflow_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = S.env_bool("TARGET_COOKIE_SECURE", False)  # True behind HTTPS
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024  # 1 MB request cap

    SESSION_IDLE_MINUTES = S.env_int("TARGET_SESSION_IDLE_MINUTES", 30)
    SESSION_ABSOLUTE_HOURS = S.env_int("TARGET_SESSION_ABSOLUTE_HOURS", 8)

    # Account lockout: protects accounts while still producing brute-force logs.
    LOCKOUT_THRESHOLD = S.env_int("TARGET_LOCKOUT_THRESHOLD", 10)
    LOCKOUT_WINDOW_SECONDS = S.env_int("TARGET_LOCKOUT_WINDOW_SECONDS", 900)
    LOCKOUT_DURATION_SECONDS = S.env_int("TARGET_LOCKOUT_DURATION_SECONDS", 300)
    MULTI_FAIL_THRESHOLD = 5        # emits `login_failed_multiple`
    RATE_WINDOW_SECONDS = 10        # emits `rate_anomaly`
    RATE_THRESHOLD = S.env_int("TARGET_RATE_THRESHOLD", 60)

    # When true the app trusts X-Forwarded-For (only for a lab reverse proxy).
    TRUST_PROXY = S.env_bool("TARGET_TRUST_PROXY", False)

    APP_LOG_FILE = S.APP_LOG_FILE
    NET_TELEMETRY_FILE = S.NET_TELEMETRY_FILE
    NET_TELEMETRY_ENABLED = S.env_bool("TARGET_NET_TELEMETRY", True)
    INTERNAL_API_KEY = S.INTERNAL_API_KEY
    FRONTEND_DIST = S.TARGET_DIR / "frontend" / "dist"
