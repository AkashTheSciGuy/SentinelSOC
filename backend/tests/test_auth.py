
import pytest
from fastapi.testclient import TestClient

from app import auth
from app.main import app


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(
        auth.settings,
        "analyst_username",
        "test-analyst",
    )

    monkeypatch.setattr(
        auth.settings,
        "analyst_password_hash",
        auth.hash_password("test-password-123"),
    )

    monkeypatch.setattr(
        auth.settings,
        "session_secret",
        "test-secret-not-for-production-123456789",
    )

    with auth.sessions_lock:
        auth.sessions.clear()

    with auth.login_attempts_lock:
            auth.login_attempts.clear()

    with TestClient(app) as test_client:
        yield test_client

    with auth.sessions_lock:
        auth.sessions.clear()


def login(client):
    return client.post(
        "/api/auth/login",
        json={
            "username": "test-analyst",
            "password": "test-password-123",
        },
    )


@pytest.mark.parametrize("path", [
    "/api/cases",
    "/api/cases/1",
    "/api/alerts",
    "/api/alerts/1/evidence",
    "/api/alerts/1/runs",
    "/api/health",
    "/api/reports/clients",
    "/api/reports/daily?client=sample-office",
    "/api/auth/me",
])
def test_unauthenticated_access(client, path):
    assert client.get(path).status_code == 401


def test_invalid_password(client):
    response = client.post(
        "/api/auth/login",
        json={
            "username": "test-analyst",
            "password": "incorrect-password",
        },
    )

    assert response.status_code == 401


def test_login_and_session(client):
    response = login(client)

    assert response.status_code == 200
    assert auth.COOKIE_NAME in response.cookies
    assert "httponly" in response.headers["set-cookie"].lower()
    assert "samesite=strict" in response.headers["set-cookie"].lower()

    session = client.get("/api/auth/me")

    assert session.status_code == 200
    assert session.json()["username"] == "test-analyst"


def test_logout(client):
    assert login(client).status_code == 200

    assert client.post("/api/auth/logout").status_code == 200

    assert client.get("/api/auth/me").status_code == 401


def test_invalid_session(client):
    client.cookies.set(
        auth.COOKIE_NAME,
        "invalid-session-token",
    )

    assert client.get("/api/auth/me").status_code == 401


def test_expired_session(client):
    token = auth.create_session("test-analyst")

    with auth.sessions_lock:
        auth.sessions[auth.token_digest(token)]["expires"] = 0

    client.cookies.set(auth.COOKIE_NAME, token)

    assert client.get("/api/auth/me").status_code == 401


def test_cross_origin_request_rejected(client):
    response = client.post(
        "/api/auth/login",
        headers={"Origin": "https://untrusted.example"},
        json={
            "username": "test-analyst",
            "password": "test-password-123",
        },
    )

    assert response.status_code == 403


def test_password_hashing():
    password = "example-password-123"

    first = auth.hash_password(password)
    second = auth.hash_password(password)

    assert first != second
    assert password not in first
    assert auth.verify_password(password, first)
    assert not auth.verify_password("wrong-password", first)

def test_login_rate_limit(client):
    for _ in range(auth.MAX_LOGIN_ATTEMPTS):
        response = client.post(
            "/api/auth/login",
            json={
                "username": "test-analyst",
                "password": "incorrect-password",
            },
        )

        assert response.status_code == 401

    response = login(client)

    assert response.status_code == 429
    assert "retry-after" in response.headers
