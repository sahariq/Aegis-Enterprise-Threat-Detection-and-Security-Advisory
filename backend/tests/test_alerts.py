import asyncio
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend import container
from backend.core import firewall
from backend.core.firewall import block_source_commands, configured_firewall
from backend.ids.alerts.mitigation import MitigationRepository
from backend.ids.alerts.sources import LiveAlertSource, StaticAlertSource
from backend.ids.serve.routers import actions, alerts


@pytest.fixture
def client():
    app = FastAPI()
    app.include_router(alerts.router)
    app.include_router(actions.router)
    return TestClient(app)


def test_blocking_hides_alerts_and_survives_a_restart(client):
    blocked = client.get("/api/alerts").json()[0]["sourceIp"]
    response = client.post("/api/ids/actions/block-ip", json={"ip": f" {blocked} "}).json()
    assert response["blocked_ips_count"] == 1 and response["firewall_applied"] is False
    assert "already blocked" in client.post("/api/ids/actions/block-ip", json={"ip": blocked}).json()["message"]
    assert blocked not in {alert["sourceIp"] for alert in client.get("/api/alerts").json()}
    assert client.post("/api/ids/actions/block-ip", json={"ip": "nope"}).status_code == 400

    history = MitigationRepository().recent_actions(10)
    assert [action["already_blocked"] for action in history] == [True, False]
    assert history[0]["status"] == "dry_run_ok"


def test_feedback(client):
    body = {"alertId": "a", "features": [{"name": "x"}], "sourceIp": "1.1.1.1"}
    assert client.post("/api/ids/actions/false-positive", json=body).json()["feedback_count"] == 1
    assert client.get("/api/ids/actions/feedback").json()["records"][0]["source_ip"] == "1.1.1.1"
    assert client.get("/api/ids/actions/history").json()["records"][0]["type"] == "false_positive"
    assert client.get("/api/ids/actions/history?limit=0").status_code == 422


def test_unreadable_state_file_is_ignored(tmp_path):
    path = tmp_path / "state.json"
    path.write_text("{broken")
    assert MitigationRepository(path).blocked_ips() == []


def test_alert_stream_skips_blocked_sources_and_records_the_rest(client, monkeypatch):
    monkeypatch.setattr(StaticAlertSource, "INTERVAL_SECONDS", 0)
    first, second = container.alert_source().snapshot()[:2]
    container.mitigation_repository().block(first["sourceIp"])
    with client.websocket_connect("/ws/alerts") as websocket:
        assert json.loads(websocket.receive_text())["id"] == second["id"]


def test_live_source_keeps_partial_lines_and_survives_rotation(tmp_path, monkeypatch):
    monkeypatch.setattr(LiveAlertSource, "POLL_SECONDS", 0.01)
    path = tmp_path / "live.json"
    path.write_text('{"id": 1}\nbroken\n{"id": ')

    async def read():
        stream = LiveAlertSource(path).stream()
        seen = [await anext(stream)]
        path.write_text('{"id": 1}\nbroken\n{"id": 2}\n')
        seen.append(await anext(stream))
        path.write_text('{"id": 3}\n')
        seen.append(await anext(stream))
        return [alert["id"] for alert in seen]

    assert asyncio.run(asyncio.wait_for(read(), 5)) == [1, 2, 3]


def test_stream_stops_when_the_client_leaves():
    from starlette.websockets import WebSocket

    from backend.ids.serve.streaming import stream_alerts

    closed = []

    async def silent():
        try:
            await asyncio.sleep(60)
            yield {}
        finally:
            closed.append(True)

    events = [{"type": "websocket.connect"}, {"type": "websocket.disconnect", "code": 1000}]

    async def receive():
        return events.pop(0)

    async def send(message):
        pass

    async def run():
        await asyncio.wait_for(stream_alerts(WebSocket({"type": "websocket"}, receive, send), silent()), 2)

    asyncio.run(run())
    assert closed == [True]


@pytest.mark.parametrize(
    "mode, state", [("disabled", "disabled"), ("dry-run", "dry_run"), ("typo", "dry_run"), ("enforce", "applied")]
)
def test_firewall_modes(monkeypatch, mode, state):
    commands = []

    def run(command, **options):
        commands.append(command)
        if command[0] == "nft":
            raise FileNotFoundError

    monkeypatch.setenv("IDS_FIREWALL_MODE", mode)
    monkeypatch.setattr(firewall.subprocess, "run", run)
    assert configured_firewall().apply(block_source_commands("10.0.0.1")).state == state
    assert [command[0] for command in commands] == (["nft", "iptables"] if mode == "enforce" else [])
