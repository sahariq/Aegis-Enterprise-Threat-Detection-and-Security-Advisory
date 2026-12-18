import asyncio

import aiohttp
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend import container
from backend.chatbot import api
from backend.chatbot.advisor import SecurityAdvisor, summarize_alerts, summarize_scans
from backend.chatbot.alert_text import format_alert, parse_latest_alert
from backend.chatbot.intents import Intent, detect_intent
from backend.chatbot.threat_catalog import classify_threat
from backend.llm import LLMChain, configured_providers

ALERT = {
    "id": "Syn_742_1774965452_142",
    "timestamp": "2026-03-31T18:29:26",
    "src_ip": "10.0.0.1",
    "src_port": 44,
    "dst_ip": "10.0.0.2",
    "dst_port": 80,
    "protocol": "ICMP/TCP",
    "attack_type": "DDoS_SYN",
    "severity": "critical",
    "score": 0.97,
    "label": "ATTACK",
}


@pytest.fixture
def client(monkeypatch, silent_llm):
    monkeypatch.setattr(container, "llm", lambda: silent_llm)
    app = FastAPI()
    app.include_router(api.router)
    return TestClient(app)


@pytest.fixture
def ask(client):
    session_id = client.post("/api/chatbot/sessions", json={"user_context": None}).json()["id"]

    def send(query):
        return client.post("/api/chatbot/query", json={"session_id": session_id, "query": query}).json()["answer"]

    return send


@pytest.mark.parametrize(
    "text, intent",
    [
        ("hello", Intent.GREETING),
        ("how do I fix it", Intent.REMEDIATE),
        ("how bad is this", Intent.IMPACT),
        ("next steps", Intent.NEXT_STEPS),
        ("which ip", Intent.SOURCE),
        ("mitre", Intent.MITRE),
        ("ATT&CK mapping", Intent.MITRE),
        ("explain this attack", Intent.EXPLAIN),
        ("explain", Intent.EXPLAIN),
        ("nmap output", Intent.PENTEST),
        ("10.0.0.1:80", Intent.FULL_ANALYSIS),
        ("SHAP values", Intent.XAI),
        ("weather", Intent.GENERAL),
    ],
)
def test_intents(text, intent):
    assert detect_intent(text) is intent


def test_threat_classification():
    assert classify_threat("SSL_Renegotiation_Attack").name == "SSL/TLS Renegotiation Attack"
    assert classify_threat("sunny weather") is None


def test_alert_lines_round_trip():
    line = parse_latest_alert(f"old\n{format_alert({**ALERT, 'severity': 'low'})}\n{format_alert(ALERT)}  explain")
    assert line.severity == "critical" and line.src_ip == "10.0.0.1:44"
    assert line.protocol == "ICMP/TCP" and line.confidence == "97%"
    assert parse_latest_alert(format_alert({**ALERT, "timestamp": "2026-03-31T18:29:26Z"}))
    assert parse_latest_alert("nothing here") is None


def test_alert_id_is_found_anywhere_in_the_message(client, ask):
    assert client.post("/api/chatbot/alerts/store", json=ALERT).json() == {"stored": True}
    assert "DDoS_SYN" in ask(f"please explain alert {ALERT['id']}")
    assert "`10.0.0.1:44`" in ask("who is the attacker?")
    assert "Phishing" in ask("what is phishing")
    assert client.get(f"/api/chatbot/alerts/{ALERT['id']}").json()["src_ip"] == "10.0.0.1"
    assert client.get("/api/chatbot/alerts/unknown").status_code == 404


def test_threat_level_reaches_the_dashboard(client):
    session_id = client.post("/api/chatbot/sessions").json()["id"]
    body = {"session_id": session_id, "query": "explain ddos"}
    assert client.post("/api/chatbot/query", json=body).json()["threat_level"] == "critical"


def test_scan_id_is_resolved(client, ask, scan, silent_llm):
    container.scan_repository().add(scan)
    ask(f"explain {scan['id']}")
    assert "Open Ports: 80/tcp (http), 22/tcp (ssh) | Vulnerabilities: 1" in silent_llm.prompts[-1]
    assert "**Port 80/tcp** (http)" in ask(f"explain scan-{scan['id']}")


def test_questions_without_an_alert_do_not_invent_one(ask):
    assert "bit more context" in ask("how bad is this")
    assert "**DDoS / SYN Flood Attack**" in ask("explain ddos")


def test_provider_answer_is_used_and_failures_are_reported(ask, silent_llm, monkeypatch):
    silent_llm.answer = "from the model"
    assert ask("hello") == "from the model"

    async def fail(self, query):
        raise RuntimeError

    monkeypatch.setattr(SecurityAdvisor, "analyze_threat", fail)
    assert "ran into a problem" in ask("hello")


def test_unknown_session(client):
    body = {"session_id": "x", "query": "x"}
    assert client.post("/api/chatbot/query", json=body).status_code == 404
    assert client.get("/api/chatbot/sessions/x/integrate/ids").status_code == 404
    assert client.get("/api/chatbot/export/x").status_code == 404


def test_summaries(client, scan):
    assert "critical" in summarize_alerts([ALERT]).threat_level
    assert "1 vulnerabilities" in summarize_scans([scan]).summary
    container.scan_repository().add(scan)
    session_id = client.post("/api/chatbot/sessions").json()["id"]
    body = client.get(f"/api/chatbot/sessions/{session_id}/integrate/pentest").json()
    assert body["scan_count"] == 1 and body["analysis"]["threat_level"] == "critical"


class FakeProvider:
    def __init__(self, name, *results):
        self.name = name
        self.results = list(results)

    async def complete(self, prompt):
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


def _http_error(status):
    return aiohttp.ClientResponseError(None, (), status=status)


@pytest.mark.parametrize(
    "first, expected",
    [
        ((_http_error(429), "recovered"), "recovered"),
        ((_http_error(503), _http_error(503)), "second"),
        ((_http_error(401),), "second"),
        ((OSError(),), "second"),
        (("",), "second"),
    ],
)
def test_llm_chain_falls_back(first, expected):
    chain = LLMChain([FakeProvider("a", *first), FakeProvider("b", "second")], retry_seconds=0)
    assert asyncio.run(chain.complete("x")) == expected


def test_llm_chain_without_answers():
    assert asyncio.run(LLMChain([FakeProvider("a", OSError())]).complete("x")) is None


def test_provider_order_skips_missing_keys(monkeypatch):
    for name in ("GEMINI_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "k")
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    assert [provider.name for provider in configured_providers()] == ["groq", "ollama"]
