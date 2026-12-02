"""Target application: auth, sessions, CSRF, RBAC, validation and safe logging."""
import json

import pytest

from config import settings as S
from target_app.backend.app import create_app


@pytest.fixture(scope="module")
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def csrf(c):
    return {"X-CSRF-Token": c.get("/api/auth/csrf").json["csrf_token"]}


def events():
    return [json.loads(line) for line in S.APP_LOG_FILE.read_text().splitlines()]


def test_register_login_logout_and_logs(client):
    h = csrf(client)
    assert client.post("/api/auth/register", json={"username": "alice", "email": "a@x.io", "password": "Secret123"}, headers=h).status_code == 201
    r = client.post("/api/auth/login", json={"username": "alice", "password": "Secret123"}, headers=h)
    assert r.status_code == 200
    h = {"X-CSRF-Token": r.json["csrf_token"]}
    assert client.get("/api/dashboard").status_code == 200
    assert client.post("/api/auth/logout", headers=h).status_code == 200
    assert client.get("/api/dashboard").status_code == 401
    types = [e["event_type"] for e in events()]
    for t in ("user_registered", "login_success", "session_created", "logout", "unauthorized_access", "http_request"):
        assert t in types
    raw = S.APP_LOG_FILE.read_text()
    assert "Secret123" not in raw  # passwords never logged


def test_csrf_required(client):
    r = client.post("/api/auth/register", json={"username": "bob", "email": "b@x.io", "password": "Secret123"})
    assert r.status_code == 403


def test_validation(client):
    h = csrf(client)
    r = client.post("/api/auth/register", json={"username": "x", "email": "bad", "password": "short"}, headers=h)
    assert r.status_code == 400 and r.json["field"] == "username"


def test_failed_logins_lockout(client):
    h = csrf(client)
    client.post("/api/auth/register", json={"username": "carol", "email": "c@x.io", "password": "Secret123"}, headers=h)
    codes = [client.post("/api/auth/login", json={"username": "carol", "password": f"wrong{i}"}, headers=h).status_code for i in range(11)]
    assert codes[:10] == [401] * 10 and codes[10] == 423
    types = [e["event_type"] for e in events()]
    assert "login_failed_multiple" in types and "account_locked" in types


def test_rbac_and_idor(client):
    h = csrf(client)
    client.post("/api/auth/register", json={"username": "dave", "email": "d@x.io", "password": "Secret123"}, headers=h)
    r = client.post("/api/auth/login", json={"username": "dave", "password": "Secret123"}, headers=h)
    h = {"X-CSRF-Token": r.json["csrf_token"]}
    assert client.get("/api/admin/users").status_code == 403
    assert client.put("/api/notes/999", json={"title": "x"}, headers=h).status_code == 404
    reasons = [e["metadata"].get("reason") for e in events() if e["event_type"] == "unauthorized_access"]
    assert "insufficient_role" in reasons


def test_suspicious_request_rejected_and_logged(client):
    r = client.get("/api/search?q=' OR 1=1 --")
    assert r.status_code == 400
    sus = [e for e in events() if e["event_type"] == "suspicious_request"]
    assert sus and "sql_injection" in sus[-1]["metadata"]["patterns"]


def test_app_error_logged(client):
    assert client.get("/api/debug/error").status_code == 500
    assert any(e["event_type"] == "app_error" for e in events())
