"""Central configuration shared by the Target App and the SOC Platform.

Values are read from environment variables, optionally loaded from a `.env`
file at the project root (see `.env.example`). Nothing here is secret by
default: secrets are generated on first run and written to `instance/` folders
that are excluded from version control.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv(ROOT / ".env")


def env(key: str, default: str | None = None) -> str | None:
    return os.environ.get(key, default)


def env_int(key: str, default: int) -> int:
    try:
        return int(os.environ.get(key, default))
    except (TypeError, ValueError):
        return default


def env_float(key: str, default: float) -> float:
    try:
        return float(os.environ.get(key, default))
    except (TypeError, ValueError):
        return default


def env_bool(key: str, default: bool) -> bool:
    val = os.environ.get(key)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def persistent_secret(path: Path, nbytes: int = 32) -> str:
    """Return a secret stored in `path`, creating it on first use."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        value = path.read_text(encoding="utf-8").strip()
        if value:
            return value
    value = secrets.token_hex(nbytes)
    path.write_text(value, encoding="utf-8")
    return value


# ---------------------------------------------------------------- network
TARGET_HOST = env("TARGET_HOST", "127.0.0.1")
TARGET_BIND = env("TARGET_BIND", "0.0.0.0")
TARGET_PORT = env_int("TARGET_PORT", 5001)
SOC_HOST = env("SOC_HOST", "127.0.0.1")
SOC_BIND = env("SOC_BIND", "127.0.0.1")
SOC_PORT = env_int("SOC_PORT", 5000)
TARGET_URL = env("TARGET_URL", f"http://{TARGET_HOST}:{TARGET_PORT}")
SOC_URL = env("SOC_URL", f"http://{SOC_HOST}:{SOC_PORT}")

# ---------------------------------------------------------------- shared paths
TARGET_DIR = ROOT / "target_app"
SOC_DIR = ROOT / "soc_platform"
TARGET_LOG_DIR = Path(env("TARGET_LOG_DIR", str(TARGET_DIR / "logs")))
APP_LOG_FILE = TARGET_LOG_DIR / "app_events.jsonl"
NET_TELEMETRY_FILE = TARGET_LOG_DIR / "net_telemetry.jsonl"

# Shared key the SOC uses to call the Target App's internal response API
# (approved IP blocks). Both processes read the same file.
INTERNAL_API_KEY = env("INTERNAL_API_KEY") or persistent_secret(ROOT / "config" / ".internal_api_key")
