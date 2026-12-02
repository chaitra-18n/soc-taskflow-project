"""Dashboard, profile, notes/tasks, search, support form, admin and internal response API."""
from __future__ import annotations

import hmac
import time

from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import func
from werkzeug.security import check_password_hash, generate_password_hash

from ..models import Activity, BlockedIP, Note, SupportTicket, User, UserSession, db
from ..security import (EMAIL_RE, ValidationError, client_ip, ctx_log, login_required, password_policy,
                        require_choice, require_str, role_required)

bp = Blueprint("app", __name__, url_prefix="/api")

STATUSES = {"todo", "doing", "done"}
PRIORITIES = {"low", "normal", "high"}
CATEGORIES = {"bug", "billing", "account", "feature", "other"}


def _validation_failed(e: ValidationError):
    ctx_log("validation_error", f"Input rejected: {e.message}", status_code=400, metadata={"field": e.field})
    return jsonify(error=e.message, field=e.field), 400


def _activity(action: str, detail: str = "") -> None:
    db.session.add(Activity(user_id=g.user.id, action=action, detail=detail[:255], ip=client_ip()))


# ---------------------------------------------------------------- dashboard
@bp.get("/dashboard")
@login_required
def dashboard():
    uid = g.user.id
    counts = dict(db.session.query(Note.status, func.count(Note.id)).filter(Note.user_id == uid).group_by(Note.status).all())
    recent = Activity.query.filter_by(user_id=uid).order_by(Activity.ts.desc()).limit(12).all()
    high = Note.query.filter_by(user_id=uid, priority="high").filter(Note.status != "done").count()
    tickets = SupportTicket.query.filter_by(user_id=uid).count()
    return jsonify(
        user=g.user.to_dict(),
        stats={"todo": counts.get("todo", 0), "doing": counts.get("doing", 0), "done": counts.get("done", 0),
               "high_priority_open": high, "tickets": tickets},
        activity=[a.to_dict() for a in recent],
    )


@bp.get("/activity")
@login_required
def activity():
    limit = min(max(request.args.get("limit", 50, type=int), 1), 200)
    rows = Activity.query.filter_by(user_id=g.user.id).order_by(Activity.ts.desc()).limit(limit).all()
    return jsonify(activity=[a.to_dict() for a in rows])


# ---------------------------------------------------------------- profile
@bp.get("/profile")
@login_required
def get_profile():
    return jsonify(user=g.user.to_dict())


@bp.put("/profile")
@login_required
def update_profile():
    data = request.get_json(silent=True) or {}
    try:
        full_name = require_str(data, "full_name", max_len=80, optional=True)
        email = require_str(data, "email", max_len=254, pattern=EMAIL_RE).lower()
        bio = require_str(data, "bio", max_len=500, optional=True)
    except ValidationError as e:
        return _validation_failed(e)
    if email != g.user.email and User.query.filter(User.email == email, User.id != g.user.id).first():
        return jsonify(error="Email already in use", field="email"), 409
    changed = [f for f, v in (("full_name", full_name), ("email", email), ("bio", bio)) if getattr(g.user, f) != v]
    g.user.full_name, g.user.email, g.user.bio = full_name, email, bio
    _activity("profile_updated", ", ".join(changed) or "no changes")
    db.session.commit()
    ctx_log("profile_updated", "Profile updated", status_code=200, metadata={"fields_changed": changed})
    return jsonify(user=g.user.to_dict())


@bp.post("/profile/password")
@login_required
def change_password():
    data = request.get_json(silent=True) or {}
    current_pw, new_pw = data.get("current_password", ""), data.get("new_password", "")
    if not isinstance(current_pw, str) or not check_password_hash(g.user.password_hash, current_pw):
        ctx_log("login_failed", "Password change rejected: wrong current password", status_code=403,
                metadata={"reason": "password_change_bad_current"})
        return jsonify(error="Current password is incorrect"), 403
    try:
        password_policy(new_pw)
    except ValidationError as e:
        return _validation_failed(e)
    g.user.password_hash = generate_password_hash(new_pw)
    # Revoke every other session after a credential change.
    UserSession.query.filter(UserSession.user_id == g.user.id, UserSession.sid_hash != g.session_hash,
                             UserSession.revoked.is_(False)).update({"revoked": True, "revoked_reason": "password_change"})
    _activity("password_changed", "Password changed; other sessions revoked")
    db.session.commit()
    ctx_log("password_changed", "Password changed and other sessions revoked", status_code=200)
    return jsonify(ok=True)


# ---------------------------------------------------------------- notes / tasks
@bp.get("/notes")
@login_required
def list_notes():
    q = Note.query.filter_by(user_id=g.user.id)
    status = request.args.get("status")
    if status in STATUSES:
        q = q.filter_by(status=status)
    return jsonify(notes=[n.to_dict() for n in q.order_by(Note.updated_at.desc()).limit(200).all()])


@bp.post("/notes")
@login_required
def create_note():
    data = request.get_json(silent=True) or {}
    try:
        title = require_str(data, "title", max_len=120)
        body = require_str(data, "body", max_len=5000, optional=True)
        status = require_choice(data, "status", STATUSES, "todo")
        priority = require_choice(data, "priority", PRIORITIES, "normal")
    except ValidationError as e:
        return _validation_failed(e)
    note = Note(user_id=g.user.id, title=title, body=body, status=status, priority=priority)
    db.session.add(note)
    db.session.flush()
    _activity("note_created", title)
    db.session.commit()
    ctx_log("note_created", "Task created", status_code=201, metadata={"note_id": note.id, "priority": priority})
    return jsonify(note=note.to_dict()), 201


def _owned_note(note_id: int):
    note = db.session.get(Note, note_id)
    if note is None:
        return None, (jsonify(error="Not found"), 404)
    if note.user_id != g.user.id:
        # Insecure-direct-object-reference attempt: log it, reveal nothing.
        ctx_log("unauthorized_access", "Access to another user's resource", status_code=404,
                metadata={"reason": "idor_attempt", "resource": "note", "resource_id": note_id})
        return None, (jsonify(error="Not found"), 404)
    return note, None


@bp.put("/notes/<int:note_id>")
@login_required
def update_note(note_id: int):
    note, err = _owned_note(note_id)
    if err:
        return err
    data = request.get_json(silent=True) or {}
    try:
        note.title = require_str(data, "title", max_len=120) if "title" in data else note.title
        note.body = require_str(data, "body", max_len=5000, optional=True) if "body" in data else note.body
        note.status = require_choice(data, "status", STATUSES) if "status" in data else note.status
        note.priority = require_choice(data, "priority", PRIORITIES) if "priority" in data else note.priority
    except ValidationError as e:
        db.session.rollback()
        return _validation_failed(e)
    _activity("note_updated", note.title)
    db.session.commit()
    ctx_log("note_updated", "Task updated", status_code=200, metadata={"note_id": note.id, "status": note.status})
    return jsonify(note=note.to_dict())


@bp.delete("/notes/<int:note_id>")
@login_required
def delete_note(note_id: int):
    note, err = _owned_note(note_id)
    if err:
        return err
    title = note.title
    db.session.delete(note)
    _activity("note_deleted", title)
    db.session.commit()
    ctx_log("note_deleted", "Task deleted", status_code=200, metadata={"note_id": note_id})
    return jsonify(ok=True)


@bp.get("/search")
@login_required
def search():
    term = (request.args.get("q") or "").strip()[:100]
    if not term:
        return jsonify(results=[])
    like = f"%{term}%"  # bound parameter: ORM escapes it, no SQL injection possible
    rows = (Note.query.filter(Note.user_id == g.user.id)
            .filter((Note.title.ilike(like)) | (Note.body.ilike(like))).limit(50).all())
    ctx_log("search_performed", "Search executed", status_code=200, metadata={"term_length": len(term), "results": len(rows)})
    return jsonify(results=[n.to_dict() for n in rows])


# ---------------------------------------------------------------- forms
@bp.post("/support")
@login_required
def submit_ticket():
    data = request.get_json(silent=True) or {}
    try:
        subject = require_str(data, "subject", min_len=3, max_len=120)
        category = require_choice(data, "category", CATEGORIES)
        message = require_str(data, "message", min_len=10, max_len=4000)
    except ValidationError as e:
        return _validation_failed(e)
    t = SupportTicket(user_id=g.user.id, subject=subject, category=category, message=message)
    db.session.add(t)
    db.session.flush()
    _activity("support_ticket", subject)
    db.session.commit()
    ctx_log("form_submitted", "Support form submitted", status_code=201,
            metadata={"form": "support", "ticket_id": t.id, "category": category, "message_length": len(message)})
    return jsonify(ticket=t.to_dict()), 201


@bp.get("/support")
@login_required
def list_tickets():
    rows = SupportTicket.query.filter_by(user_id=g.user.id).order_by(SupportTicket.created_at.desc()).limit(50).all()
    return jsonify(tickets=[t.to_dict() for t in rows])


# ---------------------------------------------------------------- admin (role-based)
@bp.get("/admin/users")
@role_required("admin")
def admin_users():
    users = User.query.order_by(User.created_at.desc()).limit(500).all()
    return jsonify(users=[u.to_dict() | {"is_active": u.is_active} for u in users])


@bp.post("/admin/users/<int:user_id>/toggle")
@role_required("admin")
def admin_toggle(user_id: int):
    u = db.session.get(User, user_id)
    if u is None or u.id == g.user.id:
        return jsonify(error="Invalid user"), 400
    u.is_active = not u.is_active
    db.session.commit()
    ctx_log("profile_updated", "Admin changed account status", status_code=200,
            metadata={"target_user_id": u.id, "is_active": u.is_active, "by_admin": True})
    return jsonify(user=u.to_dict() | {"is_active": u.is_active})


# ---------------------------------------------------------------- internal response API (SOC only)
internal = Blueprint("internal", __name__, url_prefix="/api/internal")


def _internal_authorised() -> bool:
    key = request.headers.get("X-Internal-Key", "")
    return hmac.compare_digest(key, current_app.config["INTERNAL_API_KEY"])


@internal.before_request
def _guard():
    if not _internal_authorised():
        ctx_log("unauthorized_access", "Invalid key on internal response API", status_code=403,
                metadata={"reason": "bad_internal_key"})
        return jsonify(error="Forbidden"), 403
    return None


@internal.get("/blocklist")
def blocklist():
    return jsonify(blocked=[{"ip": b.ip, "reason": b.reason, "approved_by": b.approved_by, "created_at": b.created_at}
                            for b in BlockedIP.query.all()])


@internal.post("/blocklist")
def block_ip():
    data = request.get_json(silent=True) or {}
    ip = str(data.get("ip", ""))[:45]
    if not ip or not data.get("approved_by"):
        return jsonify(error="ip and approved_by are required (administrator approval)"), 400
    rec = BlockedIP.query.filter_by(ip=ip).first() or BlockedIP(ip=ip)
    rec.reason = str(data.get("reason", ""))[:255]
    rec.approved_by = str(data["approved_by"])[:64]
    rec.soc_action_id = data.get("action_id")
    rec.created_at = time.time()
    db.session.add(rec)
    db.session.commit()
    current_app.extensions["blocklist_cache"].invalidate()
    return jsonify(ok=True, ip=ip)


@internal.delete("/blocklist/<path:ip>")
def unblock_ip(ip: str):
    BlockedIP.query.filter_by(ip=ip).delete()
    db.session.commit()
    current_app.extensions["blocklist_cache"].invalidate()
    return jsonify(ok=True, ip=ip)
