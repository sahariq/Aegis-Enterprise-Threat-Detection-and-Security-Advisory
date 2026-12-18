"""Login, access control and input validation. Run with: python -m pytest backend/tests"""

import pytest
from fastapi import FastAPI, WebSocket
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend import auth
from backend.ids.serve import analytics_api
from backend.pentest import api as pentest_api
from backend.pentest.scanner_engine import validate_target

ADMIN = {"name": "Admin", "email": "Admin@Example.com", "password": "correct horse"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("JWT_SECRET", raising=False)
    monkeypatch.delenv("AEGIS_ALLOW_SIGNUP", raising=False)
    auth._failed_logins.clear()
    analytics_api._alerts.clear()

    app = FastAPI()
    app.include_router(auth.router)
    app.include_router(pentest_api.router)
    app.include_router(analytics_api.router)

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    @app.websocket("/ws/echo")
    async def echo(websocket: WebSocket):
        await websocket.accept()
        await websocket.send_text("hello")
        await websocket.close()

    app.add_middleware(auth.AuthMiddleware, allowed_origins=["http://localhost:5173"])
    return TestClient(app)


@pytest.fixture
def admin(client):
    assert client.post("/api/auth/signup", json=ADMIN).status_code == 201
    return client


def test_anonymous_requests_are_rejected(client):
    assert client.get("/api/health").status_code == 200
    for method, path in [
        ("GET", "/api/auth/me"),
        ("GET", "/api/pentest/history"),
        ("POST", "/api/pentest/scan"),
        ("GET", "/api/analytics/summary"),
        ("GET", "/docs"),
        ("GET", "/api/does-not-exist"),
    ]:
        assert client.request(method, path).status_code == 401, path
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/echo"):
            pass


def test_session_lifecycle(admin):
    assert admin.get("/api/auth/me").json()["user"]["email"] == "admin@example.com"
    with admin.websocket_connect("/ws/echo") as websocket:
        assert websocket.receive_text() == "hello"
    admin.post("/api/auth/logout")
    assert admin.get("/api/auth/me").status_code == 401
    response = admin.post("/api/auth/login", json={"email": "admin@example.com", "password": ADMIN["password"]})
    assert response.status_code == 200
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert "token" not in response.json()
    assert admin.get("/api/pentest/history").status_code == 200


def test_old_backdoors_are_gone(admin):
    admin.cookies.clear()
    assert admin.post("/api/auth/login", json={"email": "admin@aegis.local", "password": "admin123"}).status_code == 401
    assert admin.post("/api/auth/login", json={"email": "admin@example.com", "password": "x"}).status_code == 401
    assert admin.get("/api/auth/me", headers={"Authorization": "Bearer mock-jwt-token-aegis-123"}).status_code == 401


def test_signup_closes_after_first_account(admin, monkeypatch):
    second = {"name": "B", "email": "b@example.com", "password": "another password"}
    assert admin.get("/api/auth/status").json() == {"signup_open": False}
    assert admin.post("/api/auth/signup", json=second).status_code == 403
    monkeypatch.setenv("AEGIS_ALLOW_SIGNUP", "true")
    assert admin.post("/api/auth/signup", json=second).status_code == 201
    assert admin.post("/api/auth/signup", json=ADMIN).status_code == 409


@pytest.mark.parametrize("change", [{"name": " "}, {"email": "nope"}, {"password": "short"}])
def test_signup_validation(client, change):
    response = client.post("/api/auth/signup", json={**ADMIN, **change})
    assert response.status_code == 400 and response.json()["message"]


def test_login_lockout(admin):
    attempt = {"email": ADMIN["email"], "password": "wrong"}
    codes = [admin.post("/api/auth/login", json=attempt).status_code for _ in range(auth.MAX_FAILED_LOGINS + 1)]
    assert codes == [401] * auth.MAX_FAILED_LOGINS + [429]


def test_tokens(admin):
    token = admin.cookies[auth.COOKIE_NAME]
    admin.cookies.clear()

    def status(value):
        return admin.get("/api/auth/me", headers={"Authorization": f"Bearer {value}"}).status_code

    user_id = auth.user_from_token(token)["id"]
    assert status(token) == 200
    assert status(auth.create_token(user_id, lifetime=-10)) == 401
    assert status(auth.create_token("deleted-user")) == 401
    assert status(token[:-6] + "AAAAAA") == 401
    assert admin.get("/api/pentest/history", headers=auth.internal_headers()).status_code == 200


def test_cookie_is_ignored_for_other_origins(admin):
    def status(origin):
        return admin.get("/api/auth/me", headers={"Origin": origin}).status_code

    assert status("https://evil.example") == 401
    assert status("http://localhost:5173") == 200
    assert status("http://testserver") == 200
    with pytest.raises(WebSocketDisconnect):
        with admin.websocket_connect("/ws/echo", headers={"Origin": "https://evil.example"}):
            pass


@pytest.mark.parametrize("secret", ["too-short", "change_this_to_a_random_32_char_string"])
def test_weak_secret_is_refused(client, monkeypatch, secret):
    monkeypatch.setenv("JWT_SECRET", secret)
    with pytest.raises(RuntimeError):
        auth.check_configuration()


def test_logout_ends_the_session_on_the_server(admin):
    token = admin.cookies[auth.COOKIE_NAME]
    admin.post("/api/auth/logout")
    admin.cookies.clear()
    assert admin.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_new_password_ends_open_sessions(admin):
    assert auth.set_password(ADMIN["email"], "another password")
    assert admin.get("/api/auth/me").status_code == 401


def test_password_reset(admin):
    assert auth.set_password("ADMIN@example.com", "a new password")
    assert auth.authenticate("admin@example.com", "a new password")
    assert not auth.authenticate("admin@example.com", ADMIN["password"])
    assert not auth.set_password("nobody@example.com", "a new password")


@pytest.mark.parametrize("target", ["localhost", "10.0.0.1", "10.0.0.0/24", "::1", "scanme.nmap.org", "my_host-1.lan"])
def test_valid_scan_targets(target):
    assert validate_target(target) == target


@pytest.mark.parametrize("target", ["", "--script=exploit", "-iL/etc/passwd", "a b", "host;id", "a..b", "host\n-oN", "x/y"])
def test_scan_target_cannot_be_an_nmap_option(admin, target):
    with pytest.raises(ValueError):
        validate_target(target)
    assert admin.post("/api/pentest/scan", json={"target": target}).status_code == 400


def test_firewall_policy_validation(admin):
    policy = {"scan_id": "s", "host_ip": "10.0.0.5", "port": 22}
    response = admin.post("/api/pentest/firewall/policy", json=policy)
    assert response.status_code == 200 and response.json()["status"] == "dry_run"
    for change in [{"host_ip": "10.0.0.5 -j ACCEPT"}, {"protocol": "tcp -F"}, {"port": 0}, {"action": "drop"}]:
        assert admin.post("/api/pentest/firewall/policy", json={**policy, **change}).status_code == 422, change


def test_analytics_summary(admin):
    from datetime import datetime

    alert = {"severity": "high", "attack_type": "DDoS_SYN", "src_ip": "10.0.0.9", "confidence": 0.9}
    analytics_api.record_alert({**alert, "timestamp": datetime.now().isoformat(), "label": "ATTACK"})
    analytics_api.record_alert({**alert, "timestamp": datetime.now().isoformat(), "label": "BENIGN"})
    analytics_api.record_alert({**alert, "timestamp": "2001-01-01T00:00:00Z"})
    data = admin.get("/api/analytics/summary").json()["data"]
    assert data["summary"]["total_alerts"] == 1
    assert data["summary"]["unique_sources"] == 1
    assert data["top_talkers"][0]["ip"] == "10.0.0.9"
    assert sum(bucket["high"] for bucket in data["timeline"]) == 1
    assert admin.get("/api/analytics/summary?from_time=nonsense").status_code == 400


def test_scan_limits(admin, monkeypatch):
    assert admin.post("/api/pentest/scan", json={"target": "10.0.0.0/8"}).status_code == 400
    assert admin.post("/api/pentest/scan", json={"target": "10.0.0.1", "scan_type": "other"}).status_code == 422
    monkeypatch.setattr(pentest_api, "SCAN_RESULTS", {n: {"status": "running"} for n in range(2)})
    assert admin.post("/api/pentest/scan", json={"target": "10.0.0.1"}).status_code == 429


@pytest.mark.parametrize("mode, status", [("dry-run", "dry_run"), ("disabled", "disabled")])
def test_firewall_status_is_honest(admin, monkeypatch, mode, status):
    monkeypatch.setenv("IDS_FIREWALL_MODE", mode)
    rule = {"scan_id": "x", "host_ip": "10.0.0.1", "port": 22}
    assert admin.post("/api/pentest/firewall/policy", json=rule).json()["status"] == status
