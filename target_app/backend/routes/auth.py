"""Registration, login/logout and session management."""
from __future__ import annotations

import time

from flask import Blueprint, current_app, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

from ..models import Activity, FailedLogin, User, UserSession, db
from ..security import (EMAIL_RE, USERNAME_RE, ValidationError, create_session, csrf_token, ctx_log, client_ip,
                        login_required, password_policy, require_str, revoke_current_session)

bp = Blueprint("auth", __name__, url_prefix="/api/auth")

# A real hash so failed lookups take the same time as real password checks.
_DUMMY_HASH = generate_password_hash("timing-equaliser-0")


@bp.get("/csrf")
def get_csrf():
    return jsonify(csrf_token=csrf_token())


@bp.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    try:
        username = require_str(data, "username", min_len=3, max_len=32, pattern=USERNAME_RE)
        email = require_str(data, "email", max_len=254, pattern=EMAIL_RE).lower()
        full_name = require_str(data, "full_name", max_len=80, optional=True)
        password = data.get("password", "")
        password_policy(password)
    except ValidationError as e:
        ctx_log("validation_error", f"Registration rejected: {e.message}", status_code=400,
                username=str(data.get("username", ""))[:32], metadata={"field": e.field})
        return jsonify(error=e.message, field=e.field), 400

    if User.query.filter((User.username == username) | (User.email == email)).first():
        ctx_log("validation_error", "Registration rejected: username or email already exists", status_code=409,
                username=username, metadata={"field": "username"})
        return jsonify(error="Username or email already registered"), 409

    user = User(username=username, email=email, full_name=full_name,
                password_hash=generate_password_hash(password), role="user")
    db.session.add(user)
    db.session.flush()
    db.session.add(Activity(user_id=user.id, action="registered", detail="Account created", ip=client_ip()))
    db.session.commit()
    ctx_log("user_registered", f"New user registered: {username}", status_code=201, user=user)
    return jsonify(user=user.to_dict()), 201


@bp.post("/login")
def login():
    data = getattr(g, "pqc_payload", None) or request.get_json(silent=True) or {}
    username = str(data.get("username", ""))[:64].strip()
    password = data.get("password", "")
    ip = client_ip()
    cfg = current_app.config
    now = time.time()

    if not username or not isinstance(password, str) or not password:
        ctx_log("validation_error", "Login rejected: missing credentials", status_code=400, username=username)
        return jsonify(error="Username and password are required"), 400

    user = User.query.filter_by(username=username).first()

    if user and user.locked_until and user.locked_until > now:
        check_password_hash(_DUMMY_HASH, password)
        ctx_log("login_failed", "Login attempt on locked account", status_code=423, username=username,
                metadata={"reason": "account_locked", "user_exists": True,
                          "locked_for_seconds": int(user.locked_until - now)})
        return jsonify(error="Account temporarily locked. Try again later."), 423

    ok = check_password_hash(user.password_hash if user else _DUMMY_HASH, password) and user is not None
    if not ok or not user.is_active:
        db.session.add(FailedLogin(username=username, ip=ip, ts=now))
        db.session.commit()
        window_start = now - cfg["LOCKOUT_WINDOW_SECONDS"]
        acct_fails = FailedLogin.query.filter(FailedLogin.username == username, FailedLogin.ts >= window_start).count()
        ip_fails = FailedLogin.query.filter(FailedLogin.ip == ip, FailedLogin.ts >= window_start).count()
        reason = "inactive_account" if (user and not user.is_active) else ("unknown_user" if user is None else "bad_password")
        ctx_log("login_failed", "Failed login attempt", status_code=401, username=username,
                metadata={"reason": reason, "user_exists": user is not None,
                          "account_failures_window": acct_fails, "ip_failures_window": ip_fails})
        if ip_fails >= cfg["MULTI_FAIL_THRESHOLD"] and ip_fails % cfg["MULTI_FAIL_THRESHOLD"] == 0:
            ctx_log("login_failed_multiple", f"{ip_fails} failed logins from this IP within "
                    f"{cfg['LOCKOUT_WINDOW_SECONDS']}s", status_code=401, username=username,
                    metadata={"ip_failures_window": ip_fails, "account_failures_window": acct_fails})
        if user and acct_fails >= cfg["LOCKOUT_THRESHOLD"]:
            user.locked_until = now + cfg["LOCKOUT_DURATION_SECONDS"]
            db.session.commit()
            ctx_log("account_locked", f"Account locked after {acct_fails} failures", status_code=423,
                    username=username, metadata={"lock_seconds": cfg["LOCKOUT_DURATION_SECONDS"]})
        return jsonify(error="Invalid username or password"), 401

    user.last_login_at = now
    user.locked_until = 0
    sid_hash = create_session(user)
    db.session.add(Activity(user_id=user.id, action="login", detail="Signed in", ip=ip))
    db.session.commit()
    g.user = user
    recent_fails = FailedLogin.query.filter(FailedLogin.ip == ip, FailedLogin.ts >= now - 600).count()
    ctx_log("login_success", "User logged in", status_code=200, user=user,
            metadata={"recent_ip_failures": recent_fails})
    ctx_log("session_created", "New authenticated session", user=user,
            metadata={"session_ttl_hours": cfg["SESSION_ABSOLUTE_HOURS"], "sid_prefix": sid_hash[:12]})
    return jsonify(user=user.to_dict(), csrf_token=csrf_token())


@bp.post("/logout")
@login_required
def logout():
    user = g.user
    db.session.add(Activity(user_id=user.id, action="logout", detail="Signed out", ip=client_ip()))
    db.session.commit()
    ctx_log("logout", "User logged out", status_code=200, user=user)
    revoke_current_session("logout")
    # The session (and its CSRF token) is gone; hand the client a fresh anonymous token.
    return jsonify(ok=True, csrf_token=csrf_token())


@bp.get("/me")
def me():
    if g.get("user") is None:
        return jsonify(user=None, csrf_token=csrf_token())
    return jsonify(user=g.user.to_dict(), csrf_token=csrf_token())


@bp.get("/sessions")
@login_required
def list_sessions():
    now = time.time()
    rows = (UserSession.query.filter_by(user_id=g.user.id, revoked=False)
            .filter(UserSession.expires_at > now).order_by(UserSession.last_seen.desc()).all())
    return jsonify(sessions=[r.to_dict(g.session_hash) for r in rows])


@bp.delete("/sessions/<int:session_id>")
@login_required
def revoke_session(session_id: int):
    rec = UserSession.query.filter_by(id=session_id, user_id=g.user.id).first()
    if rec is None:
        ctx_log("unauthorized_access", "Attempt to revoke a session not owned by user", status_code=404,
                metadata={"reason": "foreign_or_missing_session", "session_id": session_id})
        return jsonify(error="Session not found"), 404
    rec.revoked, rec.revoked_reason = True, "user_revoked"
    db.session.commit()
    ctx_log("session_revoked", "User revoked a session", status_code=200, metadata={"session_id": session_id})
    return jsonify(ok=True)


# ---------------------------------------------------------------- PQC login (ML-KEM-768 + ML-DSA-65 + AES-256-GCM)
from .. import pqc as _pqc  # noqa: E402


@bp.get("/pqc/key")
def pqc_key():
    """Public PQC key material: an ML-KEM-768 key signed with the server's ML-DSA-65 identity key."""
    if not _pqc.enabled():
        return jsonify(error="PQC login is disabled"), 404
    return jsonify(_pqc.server().public_info())


@bp.post("/pqc/login")
def pqc_login():
    """Login with credentials encrypted under ML-KEM-768. Runs the normal login() and signs the reply with ML-DSA-65."""
    if not _pqc.enabled():
        return jsonify(error="PQC login is disabled"), 404
    return _pqc.handle_login(
        request.get_json(silent=True) or {}, login,
        lambda payload: setattr(g, "pqc_payload", payload),
        lambda event, message, status, user, meta: ctx_log(event, message, status_code=status, user=user, metadata=meta),
        lambda: getattr(g, "user", None))


@bp.post("/pqc/report")
def pqc_report():
    """A PQC client reports that it refused a server key. Unverified: it is the client's claim."""
    ctx_log("unauthorized_access", "PQC client reported a rejected server key", status_code=403,
            metadata={"reason": "mitm_suspected", "reported_by": "pqc_client"})
    return jsonify(ok=True)
