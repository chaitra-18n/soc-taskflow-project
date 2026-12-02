"""SOC platform configuration. All detection thresholds are configurable via env."""
from __future__ import annotations

from config import settings as S

INSTANCE_DIR = S.SOC_DIR / "instance"
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
MODEL_DIR = S.SOC_DIR / "ml_models"
UPLOAD_DIR = INSTANCE_DIR / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


class SocConfig:
    SECRET_KEY = S.env("SOC_SECRET_KEY") or S.persistent_secret(INSTANCE_DIR / ".secret_key")
    DATABASE_URL = S.env("SOC_DATABASE_URL", f"sqlite:///{INSTANCE_DIR / 'soc.db'}")
    FRONTEND_DIST = S.SOC_DIR / "frontend" / "dist"
    MAX_UPLOAD_MB = S.env_int("SOC_MAX_UPLOAD_MB", 25)

    # ------------------------------------------------ collection
    APP_LOG_FILE = S.APP_LOG_FILE
    NET_TELEMETRY_FILE = S.NET_TELEMETRY_FILE
    # auto: try Scapy live capture, fall back to app telemetry | scapy | telemetry | off
    NET_CAPTURE_MODE = S.env("NET_CAPTURE_MODE", "auto")
    NET_IFACE = S.env("NET_IFACE")  # None = auto (loopback on Windows/Linux)
    # Suricata (NET_CAPTURE_MODE=suricata): tail its EVE JSON output
    SURICATA_EVE_FILE = S.env("SURICATA_EVE_FILE", "/var/log/suricata/eve.json")
    NET_TARGET_HOST = S.TARGET_HOST
    NET_TARGET_PORT = S.TARGET_PORT
    NET_EXCLUDE_PORTS = [int(p) for p in (S.env("NET_EXCLUDE_PORTS", f"{S.SOC_PORT},5678,5173,5174") or "").split(",") if p.strip()]
    TAIL_FROM_START = S.env_bool("SOC_TAIL_FROM_START", False)

    # ------------------------------------------------ network agent thresholds
    NET_WINDOW = S.env_int("NET_WINDOW_SECONDS", 60)
    NET_BURST_WINDOW = S.env_int("NET_BURST_WINDOW_SECONDS", 10)
    NET_PORTSCAN_PORTS = S.env_int("NET_PORTSCAN_PORTS", 15)
    NET_BURST_CONNECTIONS = S.env_int("NET_BURST_CONNECTIONS", 40)
    NET_FAILED_CONNECTIONS = S.env_int("NET_FAILED_CONNECTIONS", 20)
    NET_HALF_OPEN = S.env_int("NET_HALF_OPEN", 20)
    NET_VOLUME_BYTES = S.env_int("NET_VOLUME_BYTES", 5_000_000)

    # ------------------------------------------------ application agent thresholds
    APP_WINDOW = S.env_int("APP_WINDOW_SECONDS", 120)
    APP_FAILED_LOGINS = S.env_int("APP_FAILED_LOGINS", 5)
    APP_DISTINCT_USERS = S.env_int("APP_DISTINCT_USERS", 5)
    APP_UNAUTHORIZED = S.env_int("APP_UNAUTHORIZED", 3)
    APP_RATE_WINDOW = S.env_int("APP_RATE_WINDOW_SECONDS", 10)
    APP_RATE_REQUESTS = S.env_int("APP_RATE_REQUESTS", 30)
    APP_NOT_FOUND = S.env_int("APP_NOT_FOUND", 15)
    APP_ERRORS = S.env_int("APP_ERRORS", 5)

    # ------------------------------------------------ correlation
    CORRELATION_WINDOW = S.env_int("CORRELATION_WINDOW_SECONDS", 300)
    CAMPAIGN_MIN_IPS = S.env_int("CAMPAIGN_MIN_IPS", 3)

    # ------------------------------------------------ threat detection / ML
    ML_FEATURE_WINDOW = S.env_int("ML_FEATURE_WINDOW_SECONDS", 60)
    ML_SWEEP_INTERVAL = S.env_int("ML_SWEEP_INTERVAL_SECONDS", 15)
    ML_SWEEP_PROBA = S.env_float("ML_SWEEP_PROBA", 0.80)
    ML_SWEEP_ANOMALY = S.env_float("ML_SWEEP_ANOMALY", 0.995)
    MODEL_DIR = MODEL_DIR

    # ------------------------------------------------ alerts / n8n
    ALERT_MIN_SEVERITY = S.env("ALERT_MIN_SEVERITY", "medium")
    N8N_WEBHOOK_URL = S.env("N8N_WEBHOOK_URL", "http://127.0.0.1:5678/webhook/soc-critical-alert")
    N8N_ENABLED = S.env_bool("N8N_ENABLED", True)
    N8N_MIN_SEVERITY = S.env("N8N_MIN_SEVERITY", "critical")
    N8N_TIMEOUT = S.env_float("N8N_TIMEOUT_SECONDS", 3.0)
    N8N_MAX_ATTEMPTS = S.env_int("N8N_MAX_ATTEMPTS", 4)
    N8N_SHARED_SECRET = S.env("N8N_SHARED_SECRET", "")
    SOC_PUBLIC_URL = S.SOC_URL

    TARGET_URL = S.TARGET_URL
    INTERNAL_API_KEY = S.INTERNAL_API_KEY
