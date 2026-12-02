"""SOC authentication & role-based access (admin | analyst)."""
from __future__ import annotations

import hmac
import secrets
import time
from collections import defaultdict, deque
from functools import wraps

from flask import Blueprint, g, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from ..database.db import session_scope
from ..database.models import SocUser

bp = Blueprint("soc_auth", __name__, url_prefix="/api/auth")
_attempts: dict[str, deque] = defaultdict(deque)
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}


def current_user() -> dict | None:
    return session.get("user")


def csrf_ok() -> bool:
    expected = session.get("csrf")
    return bool(expected) and hmac.compare_digest(expected, request.headers.get("X-CSRF-Token", ""))


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        user = current_user()
        if not user:
            return jsonify(error="Authentication required"), 401
        if request.method in UNSAFE and not csrf_ok():
            return jsonify(error="CSRF token missing or invalid"), 403
        g.user = user
        return fn(*a, **kw)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*a, **kw):
        if g.user.get("role") != "admin":
            return jsonify(error="Administrator role required"), 403
        return fn(*a, **kw)
    return wrapper


def _throttled(ip: str) -> bool:
    now = time.time()
    dq = _attempts[ip]
    while dq and now - dq[0] > 300:
        dq.popleft()
    return len(dq) >= 10


@bp.get("/csrf")
def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(24)
    return jsonify(csrf_token=session["csrf"], user=current_user())


@bp.post("/login")
def login():
    ip = request.remote_addr or "?"
    if _throttled(ip):
        return jsonify(error="Too many attempts. Wait 5 minutes."), 429
    data = request.get_json(silent=True) or {}
    username, password = str(data.get("username", ""))[:32], data.get("password", "")
    with session_scope() as s:
        u = s.query(SocUser).filter_by(username=username).first()
        ok = u is not None and isinstance(password, str) and check_password_hash(u.password_hash, password)
        if ok:
            u.last_login = time.time()
            user = u.to_dict()
    if not ok:
        _attempts[ip].append(time.time())
        return jsonify(error="Invalid username or password"), 401
    session.clear()
    session["user"] = user
    session["csrf"] = secrets.token_urlsafe(24)
    session.permanent = True
    return jsonify(user=user, csrf_token=session["csrf"])


@bp.post("/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@bp.get("/me")
def me():
    return jsonify(user=current_user(), csrf_token=session.get("csrf"))


@bp.post("/password")
@login_required
def change_password():
    data = request.get_json(silent=True) or {}
    new = data.get("new_password", "")
    if not isinstance(new, str) or len(new) < 10:
        return jsonify(error="New password must be at least 10 characters"), 400
    with session_scope() as s:
        u = s.get(SocUser, g.user["id"])
        if not check_password_hash(u.password_hash, data.get("current_password", "") or ""):
            return jsonify(error="Current password is incorrect"), 403
        u.password_hash = generate_password_hash(new)
    return jsonify(ok=True)
