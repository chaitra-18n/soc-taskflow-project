"""Engine / session management. SQLite runs in WAL mode with a busy timeout so the
five agent threads, collectors and API can write concurrently without
`database is locked` errors."""
from __future__ import annotations

import secrets
import threading
from contextlib import contextmanager

from sqlalchemy import create_engine, event
from sqlalchemy.orm import scoped_session, sessionmaker
from werkzeug.security import generate_password_hash

from config import settings as S
from ..config import INSTANCE_DIR, SocConfig
from .models import Base, SocUser

_engine = None
_Session = None
_init_lock = threading.Lock()
# SQLite permits one writer at a time; serialising commits in-process avoids busy retries.
write_lock = threading.RLock()


def engine(url: str | None = None):
    global _engine, _Session
    with _init_lock:
        if _engine is None:
            url = url or SocConfig.DATABASE_URL
            kwargs = {"pool_pre_ping": True}
            if url.startswith("sqlite"):
                kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
            _engine = create_engine(url, **kwargs)
            if url.startswith("sqlite"):
                @event.listens_for(_engine, "connect")
                def _pragmas(dbapi_conn, _):
                    cur = dbapi_conn.cursor()
                    cur.execute("PRAGMA journal_mode=WAL")
                    cur.execute("PRAGMA synchronous=NORMAL")
                    cur.execute("PRAGMA busy_timeout=30000")
                    cur.execute("PRAGMA foreign_keys=ON")
                    cur.close()
            _Session = scoped_session(sessionmaker(bind=_engine, expire_on_commit=False))
    return _engine


def Session():
    engine()
    return _Session()


@contextmanager
def session_scope(write: bool = True):
    engine()
    s = _Session()
    try:
        if write:
            with write_lock:
                yield s
                s.commit()
        else:
            yield s
    except Exception:
        s.rollback()
        raise
    finally:
        _Session.remove()


def init_db(url: str | None = None, verbose: bool = True) -> None:
    eng = engine(url)
    Base.metadata.create_all(eng)
    with session_scope() as s:
        if not s.query(SocUser).filter_by(role="admin").first():
            pw = S.env("SOC_ADMIN_PASSWORD") or ("Soc-" + secrets.token_urlsafe(10))
            s.add(SocUser(username=S.env("SOC_ADMIN_USERNAME", "admin"), password_hash=generate_password_hash(pw), role="admin"))
            analyst_pw = S.env("SOC_ANALYST_PASSWORD") or ("Ana-" + secrets.token_urlsafe(10))
            s.add(SocUser(username="analyst", password_hash=generate_password_hash(analyst_pw), role="analyst"))
            cred = INSTANCE_DIR / "initial_credentials.txt"
            cred.write_text(f"admin username={S.env('SOC_ADMIN_USERNAME', 'admin')}\nadmin password={pw}\n"
                            f"analyst username=analyst\nanalyst password={analyst_pw}\n", encoding="utf-8")
            if verbose:
                print(f"[soc] created admin + analyst accounts; credentials written to {cred}")
    _register_shipped_models()


def _register_shipped_models() -> None:
    """Fresh database + pre-trained models on disk → record them in the ml_models registry."""
    import json
    from .models import MLModel
    meta_path = SocConfig.MODEL_DIR / "model_metadata.json"
    if not meta_path.exists():
        return
    with session_scope() as s:
        if s.query(MLModel).count():
            return
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        m = meta.get("metrics", {})
        for name, algo, path, metrics in (
                ("threat_classifier", "RandomForestClassifier", "random_forest.joblib", m.get("random_forest", {})),
                ("anomaly_detector", "IsolationForest", "isolation_forest.joblib", m.get("isolation_forest", {}))):
            s.add(MLModel(name=name, algorithm=algo, version=meta.get("version", "?"), trained_at=meta.get("trained_at", 0),
                          path=str(SocConfig.MODEL_DIR / path), dataset=meta.get("dataset", ""),
                          data_note=meta.get("data_note", ""), metrics=metrics, features=meta.get("features", []), active=True))
