"""Checks the wiring of the whole application, without loading the models."""

import pytest
from fastapi.testclient import TestClient

from backend.ids.detection.service import DetectionService
from backend.ids.serve.app import app


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(DetectionService, "load", lambda self: None)
    with TestClient(app, base_url="http://localhost") as client:
        account = {"name": "Admin", "email": "admin@example.com", "password": "correct horse"}
        assert client.post("/api/auth/signup", json=account).status_code == 201
        yield client


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/api/health",
        "/api/alerts",
        "/api/stats",
        "/api/models/status",
        "/api/system/status",
        "/api/detection/live",
        "/api/detection/metrics",
        "/api/detection/info",
        "/api/metrics/overview",
        "/api/explainability/syn_1",
        "/api/analytics/summary",
        "/api/evaluation/summary",
        "/api/evaluation/phase3/batch?attack_type=all",
        "/api/mock/status",
        "/api/mock/overview",
        "/api/pentest/history",
        "/api/risk-insights",
        "/api/chatbot/health",
        "/api/mitre/search?keyword=phishing",
        "/api/threat/ip/10.0.0.1",
    ],
)
def test_endpoint_answers(client, path):
    assert client.get(path).status_code == 200


def test_every_route_requires_a_login(client):
    client.cookies.clear()
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/alerts").status_code == 401


def test_invalid_evaluation_requests(client):
    assert client.get("/api/evaluation/phase1/nope").status_code == 400
    assert client.get("/api/evaluation/phase2/Syn?scenario=nope").status_code == 400


def test_mock_mode_can_be_switched(client):
    assert client.post("/api/mock/mode", json={"enabled": True}).json()["is_mock_mode"] is True
    assert client.post("/api/mock/mode", json={"enabled": False}).json()["agent_metrics"] is None
