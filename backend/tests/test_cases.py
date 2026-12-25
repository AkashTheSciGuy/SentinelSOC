

import json
from contextlib import contextmanager

import pytest

from app import auth

from fastapi.testclient import TestClient

from app.database import connect
from app.api import cases
from app.main import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "test_cases.db"

    @contextmanager
    def test_connect():
        with connect(db_path) as db:
            yield db

    monkeypatch.setattr(cases, "connect", test_connect)

    with test_connect() as db:
        db.execute("""
            INSERT INTO sources(id, client, name, kind)
            VALUES (1, 'test-office', 'linux.log', 'linux')
        """)

        db.execute("""
            INSERT INTO events(
                id, source_id, line_no, timestamp,
                host, username, ip, kind, raw
            )
            VALUES (
                1, 1, 1, '2026-12-25T10:00:00+00:00',
                'test-host', 'admin', '198.51.100.20',
                'login_success', 'Synthetic test event'
            )
        """)

        db.execute("""
            INSERT INTO alerts(
                id, rule_id, event_id, severity, title
            )
            VALUES (
                1, 'test_rule', 1, 'high',
                'Synthetic security alert'
            )
        """)

        db.execute("""
            INSERT INTO cases(
                id, alert_id, status, verdict, confidence
            )
            VALUES (1, 1, 'triaged', 'suspicious', 0.95)
        """)

        db.execute("""
            INSERT INTO alert_evidence(alert_id, event_id)
            VALUES (1, 1)
        """)

        trace = json.dumps([
            {
                "type": "conclusion",
                "proposal": {
                    "verdict": "suspicious",
                    "confidence": 0.95,
                    "summary": "Synthetic investigation",
                    "evidence_ids": [1],
                },
            }
        ])

        db.execute("""
            INSERT INTO agent_runs(
                case_id, model, status, trace,
                token_count, duration_ms
            )
            VALUES (1, 'test-model', 'triaged', ?, 100, 500)
        """, (trace,))

    monkeypatch.setattr(
        auth.settings,
        "session_secret",
        "test-only-secret-not-for-production-123456789",
    )

    token = auth.create_session("Test Analyst")

    try:
        with TestClient(app) as test_client:
            test_client.cookies.set(
                auth.COOKIE_NAME,
                token,
            )

            yield test_client

    finally:
        with auth.sessions_lock:
            auth.sessions.pop(
                auth.token_digest(token),
                None,
            )


def test_list_cases(client):
    response = client.get("/api/cases")

    assert response.status_code == 200
    assert len(response.json()) == 1


def test_case_detail(client):
    response = client.get("/api/cases/1")

    assert response.status_code == 200

    case = response.json()

    assert case["verdict"] == "suspicious"
    assert len(case["evidence"]) == 1
    assert len(case["runs"]) == 1


def test_missing_case(client):
    response = client.get("/api/cases/999")
    assert response.status_code == 404


def test_case_assignment(client):
    response = client.post(
        "/api/cases/1/assign",
        json={
            "analyst": "Test Analyst",
            "assigned_to": "Analyst One",
        },
    )

    assert response.status_code == 200

    case = client.get("/api/cases/1").json()

    assert case["assigned_to"] == "Analyst One"
    assert case["history"][0]["action"] == "assigned"


def test_add_comment(client):
    response = client.post(
        "/api/cases/1/comments",
        json={
            "analyst": "Test Analyst",
            "comment": "Evidence reviewed.",
        },
    )

    assert response.status_code == 201

    case = client.get("/api/cases/1").json()

    assert case["comments"][0]["comment"] == "Evidence reviewed."


def test_accept_verdict(client):
    response = client.post(
        "/api/cases/1/review",
        json={
            "analyst": "Test Analyst",
            "action": "accept",
        },
    )

    assert response.status_code == 200

    case = client.get("/api/cases/1").json()

    assert case["status"] == "reviewed"
    assert case["analyst_verdict"] == "suspicious"


def test_override_verdict(client):
    response = client.post(
        "/api/cases/1/review",
        json={
            "analyst": "Test Analyst",
            "action": "override",
            "verdict": "benign",
            "reason": "Authorized administrator activity.",
        },
    )

    assert response.status_code == 200

    case = client.get("/api/cases/1").json()

    assert case["verdict"] == "suspicious"
    assert case["analyst_verdict"] == "benign"


def test_override_requires_reason(client):
    response = client.post(
        "/api/cases/1/review",
        json={
            "analyst": "Test Analyst",
            "action": "override",
            "verdict": "benign",
        },
    )

    assert response.status_code == 422


def test_manual_review(client):
    response = client.post(
        "/api/cases/1/review",
        json={
            "analyst": "Test Analyst",
            "action": "manual",
            "verdict": "inconclusive",
            "reason": "Additional evidence required.",
        },
    )

    assert response.status_code == 200
    assert response.json()["analyst_verdict"] == "inconclusive"


def test_close_without_review(client):
    response = client.post(
        "/api/cases/1/close",
        json={
            "analyst": "Test Analyst",
            "reason": "Investigation complete.",
        },
    )

    assert response.status_code == 409


def test_close_reviewed_case(client):
    review = client.post(
        "/api/cases/1/review",
        json={
            "analyst": "Test Analyst",
            "action": "accept",
        },
    )

    assert review.status_code == 200

    response = client.post(
        "/api/cases/1/close",
        json={
            "analyst": "Test Analyst",
            "reason": "Investigation complete.",
        },
    )

    assert response.status_code == 200

    case = client.get("/api/cases/1").json()

    assert case["status"] == "closed"
    assert case["closing_reason"] == "Investigation complete."


def test_closed_case_protection(client):
    client.post(
        "/api/cases/1/review",
        json={
            "analyst": "Test Analyst",
            "action": "accept",
        },
    )

    client.post(
        "/api/cases/1/close",
        json={
            "analyst": "Test Analyst",
            "reason": "Investigation complete.",
        },
    )

    response = client.post(
        "/api/cases/1/comments",
        json={
            "analyst": "Test Analyst",
            "comment": "Attempt to modify closed case.",
        },
    )

    assert response.status_code == 409
