"""Target application data model (SQLAlchemy)."""
from __future__ import annotations

import time

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def now() -> float:
    return time.time()


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32), unique=True, nullable=False, index=True)
    email = db.Column(db.String(254), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name = db.Column(db.String(80), default="")
    bio = db.Column(db.String(500), default="")
    role = db.Column(db.String(16), default="user", nullable=False)  # user | admin
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.Float, default=now)
    updated_at = db.Column(db.Float, default=now, onupdate=now)
    last_login_at = db.Column(db.Float)
    locked_until = db.Column(db.Float, default=0)

    sessions = db.relationship("UserSession", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    notes = db.relationship("Note", backref="owner", lazy="dynamic", cascade="all, delete-orphan")

    def to_dict(self) -> dict:
        return {
            "id": self.id, "username": self.username, "email": self.email,
            "full_name": self.full_name or "", "bio": self.bio or "", "role": self.role,
            "created_at": self.created_at, "last_login_at": self.last_login_at,
        }


class UserSession(db.Model):
    """Server-side session record. The cookie only carries the random `sid`."""
    __tablename__ = "user_sessions"
    id = db.Column(db.Integer, primary_key=True)
    sid_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    ip = db.Column(db.String(45))
    user_agent = db.Column(db.String(255))
    created_at = db.Column(db.Float, default=now)
    last_seen = db.Column(db.Float, default=now)
    expires_at = db.Column(db.Float, nullable=False)
    revoked = db.Column(db.Boolean, default=False)
    revoked_reason = db.Column(db.String(32))

    def to_dict(self, current_hash: str | None = None) -> dict:
        return {
            "id": self.id, "ip": self.ip, "user_agent": (self.user_agent or "")[:120],
            "created_at": self.created_at, "last_seen": self.last_seen,
            "expires_at": self.expires_at, "current": self.sid_hash == current_hash,
        }


class FailedLogin(db.Model):
    __tablename__ = "failed_logins"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), index=True)
    ip = db.Column(db.String(45), index=True)
    ts = db.Column(db.Float, default=now, index=True)


class Note(db.Model):
    __tablename__ = "notes"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    title = db.Column(db.String(120), nullable=False)
    body = db.Column(db.Text, default="")
    status = db.Column(db.String(16), default="todo")  # todo | doing | done
    priority = db.Column(db.String(8), default="normal")  # low | normal | high
    created_at = db.Column(db.Float, default=now)
    updated_at = db.Column(db.Float, default=now, onupdate=now)

    def to_dict(self) -> dict:
        return {"id": self.id, "title": self.title, "body": self.body, "status": self.status,
                "priority": self.priority, "created_at": self.created_at, "updated_at": self.updated_at}


class SupportTicket(db.Model):
    __tablename__ = "support_tickets"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), index=True)
    subject = db.Column(db.String(120), nullable=False)
    category = db.Column(db.String(24), nullable=False)
    message = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.Float, default=now)

    def to_dict(self) -> dict:
        return {"id": self.id, "subject": self.subject, "category": self.category,
                "message": self.message, "created_at": self.created_at}


class Activity(db.Model):
    """User-visible activity feed (separate from the security log stream)."""
    __tablename__ = "activity"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), index=True)
    action = db.Column(db.String(48), nullable=False)
    detail = db.Column(db.String(255), default="")
    ip = db.Column(db.String(45))
    ts = db.Column(db.Float, default=now, index=True)

    def to_dict(self) -> dict:
        return {"id": self.id, "action": self.action, "detail": self.detail, "ip": self.ip, "ts": self.ts}


class BlockedIP(db.Model):
    """IPs blocked at the application layer, only after SOC administrator approval."""
    __tablename__ = "blocked_ips"
    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(45), unique=True, nullable=False)
    reason = db.Column(db.String(255))
    approved_by = db.Column(db.String(64))
    soc_action_id = db.Column(db.Integer)
    created_at = db.Column(db.Float, default=now)
