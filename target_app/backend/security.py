"""Security primitives for the target application.

- Server-side sessions (random sid in a signed HttpOnly cookie, sha256 stored)
- CSRF double-submit token bound to the Flask session
- Role-based access decorators
- Input validation helpers
- Suspicious-payload detection (logged, never executed: all DB access is ORM-parameterised)
- Per-IP request-rate tracking
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from flask import current_app, g, jsonify, request, session

from . import event_log
from .models import User, UserSession, db

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[A-Za-z]{2,24}$")

SUSPICIOUS_PATTERNS = {
    "sql_injection": re.compile(
        r"(\bunion\b.{0,20}\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|'\s*or\s*'|--\s*$|;\s*drop\s+table|\bsleep\s*\(|"
        r"\bbenchmark\s*\(|information_schema|\bxp_cmdshell\b|'\s*;\s*--)", re.I),
    "xss": re.compile(r"(<\s*script|javascript:|on(error|load|mouseover)\s*=|<\s*img[^>]+src\s*=|<\s*svg[^>]*on\w+=|document\.cookie)", re.I),
    "path_traversal": re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|/etc/passwd|c:\\windows\\)", re.I),
    "command_injection": re.compile(r"(;\s*(cat|ls|wget|curl|nc|bash|sh|powershell)\b|\|\s*(cat|ls|nc|bash|sh)\b|`[^`]+`|\$\([^)]+\))", re.I),
    "ssti": re.compile(r"(\{\{.*\}\}|\{%.*%\}|\$\{.*\})"),
}
SEVERITY_OF_PATTERN = {"sql_injection": "high", "command_injection": "high", "path_traversal": "high",
                       "xss": "medium", "ssti": "medium"}


# ---------------------------------------------------------------- request context

def client_ip() -> str:
    if current_app.config.get("TRUST_PROXY"):
        fwd = request.headers.get("X-Forwarded-For", "")
        if fwd:
            return fwd.split(",")[0].strip()[:45]
    return (request.remote_addr or "unknown")[:45]


def client_port() -> int | None:
    try:
        return int(request.environ.get("REMOTE_PORT"))
    except (TypeError, ValueError):
        return None


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def ctx_log(event_type: str, description: str, *, status_code: int | None = None, user: User | None = None,
            username: str | None = None, metadata: dict | None = None) -> dict:
    """Log an event with the current request context filled in."""
    u = user if user is not None else getattr(g, "user", None)
    return event_log.log_event(
        event_type, description,
        user_id=u.id if u else None, username=username or (u.username if u else None),
        source_ip=client_ip(), source_port=client_port(), method=request.method,
        endpoint=request.path[:200], status_code=status_code,
        session=(getattr(g, "session_hash", None) or "")[:12] or None,
        user_agent=request.headers.get("User-Agent", ""), metadata=metadata,
    )


# ---------------------------------------------------------------- sessions

def create_session(user: User) -> str:
    sid = secrets.token_urlsafe(32)
    cfg = current_app.config
    now = time.time()
    rec = UserSession(sid_hash=sha(sid), user_id=user.id, ip=client_ip(),
                      user_agent=request.headers.get("User-Agent", "")[:255],
                      created_at=now, last_seen=now, expires_at=now + cfg["SESSION_ABSOLUTE_HOURS"] * 3600)
    db.session.add(rec)
    session.clear()
    session["sid"] = sid
    session["csrf"] = secrets.token_urlsafe(24)
    session.permanent = True
    g.session_hash = rec.sid_hash
    return rec.sid_hash


def load_session() -> None:
    """Resolve g.user from the session cookie; expire idle/absolute-timeout sessions."""
    g.user = None
    g.session_hash = None
    sid = session.get("sid")
    if not sid:
        return
    rec = UserSession.query.filter_by(sid_hash=sha(sid)).first()
    if rec is None or rec.revoked:
        session.pop("sid", None)
        return
    now = time.time()
    idle = current_app.config["SESSION_IDLE_MINUTES"] * 60
    if now > rec.expires_at or now - rec.last_seen > idle:
        rec.revoked, rec.revoked_reason = True, "expired"
        db.session.commit()
        g.session_hash = rec.sid_hash
        ctx_log("session_expired", "Session expired (idle or absolute timeout)", user=rec.user,
                metadata={"idle_seconds": int(now - rec.last_seen)})
        session.pop("sid", None)
        return
    if now - rec.last_seen > 30:  # throttle writes
        rec.last_seen = now
        db.session.commit()
    if not rec.user.is_active:
        return
    g.user = rec.user
    g.session_hash = rec.sid_hash


def revoke_current_session(reason: str = "logout") -> None:
    sid = session.get("sid")
    if sid:
        rec = UserSession.query.filter_by(sid_hash=sha(sid)).first()
        if rec:
            rec.revoked, rec.revoked_reason = True, reason
            db.session.commit()
    session.clear()


# ---------------------------------------------------------------- CSRF

def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(24)
    return session["csrf"]


def csrf_valid() -> bool:
    expected = session.get("csrf")
    supplied = request.headers.get("X-CSRF-Token", "")
    return bool(expected) and hmac.compare_digest(expected, supplied)


# ---------------------------------------------------------------- access control

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if g.get("user") is None:
            ctx_log("unauthorized_access", "Unauthenticated request to protected endpoint", status_code=401,
                    metadata={"reason": "no_session"})
            return jsonify(error="Authentication required"), 401
        return fn(*args, **kwargs)
    return wrapper


def role_required(role: str):
    def deco(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            if g.user.role != role:
                ctx_log("unauthorized_access", f"User lacks role '{role}'", status_code=403,
                        metadata={"reason": "insufficient_role", "required_role": role, "user_role": g.user.role})
                return jsonify(error="Forbidden"), 403
            return fn(*args, **kwargs)
        return wrapper
    return deco


# ---------------------------------------------------------------- validation

class ValidationError(ValueError):
    def __init__(self, field: str, message: str):
        super().__init__(message)
        self.field, self.message = field, message


def require_str(data: dict, field: str, *, min_len: int = 1, max_len: int = 255, pattern: re.Pattern | None = None,
                optional: bool = False) -> str:
    val = data.get(field)
    if val is None or val == "":
        if optional:
            return ""
        raise ValidationError(field, f"{field} is required")
    if not isinstance(val, str):
        raise ValidationError(field, f"{field} must be text")
    val = val.strip()
    if not (min_len <= len(val) <= max_len):
        raise ValidationError(field, f"{field} must be {min_len}-{max_len} characters")
    if pattern is not None and not pattern.match(val):
        raise ValidationError(field, f"{field} has an invalid format")
    return val


def require_choice(data: dict, field: str, choices: set[str], default: str | None = None) -> str:
    val = data.get(field, default)
    if val not in choices:
        raise ValidationError(field, f"{field} must be one of {sorted(choices)}")
    return val


def password_policy(pw: str) -> None:
    if not isinstance(pw, str) or len(pw) < 8 or len(pw) > 128:
        raise ValidationError("password", "Password must be 8-128 characters")
    if not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw):
        raise ValidationError("password", "Password must contain letters and digits")


# ---------------------------------------------------------------- payload inspection

def _walk_strings(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if event_log.SENSITIVE_KEY.search(str(k)):
                continue  # never inspect or log credential fields
            yield from _walk_strings(v, f"{prefix}{k}.")
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:50]):
            yield from _walk_strings(v, f"{prefix}{i}.")
    elif isinstance(obj, str):
        yield prefix.rstrip("."), obj


def inspect_request() -> list[dict]:
    """Return matched attack signatures in path, query and JSON/form body."""
    findings = []
    candidates = [("path", request.path)]
    candidates += [(f"query.{k}", v) for k, v in request.args.items()]
    if request.form:
        candidates += [(f"form.{k}", v) for k, v in request.form.items() if not event_log.SENSITIVE_KEY.search(k)]
    js = request.get_json(silent=True) if request.is_json else None
    if js is not None:
        candidates += [(f"json.{k}", v) for k, v in _walk_strings(js)]
    for location, value in candidates:
        for name, rx in SUSPICIOUS_PATTERNS.items():
            if rx.search(value or ""):
                findings.append({"pattern": name, "location": location, "sample": value[:80]})
    return findings


# ---------------------------------------------------------------- rate tracking

class RateTracker:
    def __init__(self):
        self.hits: dict[str, deque] = defaultdict(deque)
        self.flagged_until: dict[str, float] = {}
        self.lock = threading.Lock()

    def hit(self, ip: str, window: int, threshold: int) -> int | None:
        """Record a hit; return the count when the IP first crosses the threshold in a window."""
        now = time.time()
        with self.lock:
            dq = self.hits[ip]
            dq.append(now)
            while dq and now - dq[0] > window:
                dq.popleft()
            if len(dq) >= threshold and self.flagged_until.get(ip, 0) < now:
                self.flagged_until[ip] = now + window
                return len(dq)
            if len(self.hits) > 5000:  # bound memory
                for k in [k for k, v in self.hits.items() if not v][:1000]:
                    self.hits.pop(k, None)
        return None


rate_tracker = RateTracker()


def apply_security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    resp.headers.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; "
        "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
    if request.path.startswith("/api/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp
