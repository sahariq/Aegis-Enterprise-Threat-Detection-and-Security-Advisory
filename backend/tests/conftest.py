import pytest

from backend import container


@pytest.fixture(autouse=True)
def fresh_services(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("IDS_ACTIONS_STATE_FILE", raising=False)
    monkeypatch.delenv("IDS_FIREWALL_MODE", raising=False)
    for provider in vars(container).values():
        if hasattr(provider, "reset"):
            provider.reset()


class SilentLLM:
    def __init__(self, answer=None):
        self.answer = answer
        self.prompts = []

    async def complete(self, prompt):
        self.prompts.append(prompt)
        return self.answer


@pytest.fixture
def silent_llm():
    return SilentLLM()


@pytest.fixture
def scan():
    return {
        "id": "8b1f6a52-1111-4222-8333-944445555666",
        "target": "10.0.0.4",
        "type": "quick",
        "status": "completed",
        "created_at": "2026-01-01T00:00:00",
        "result": {
            "hosts": [
                {
                    "ip": "10.0.0.4",
                    "status": "up",
                    "ports": [
                        {
                            "port": 80,
                            "protocol": "tcp",
                            "service": "http",
                            "vulnerabilities": [{"id": "CVE-2021-40438", "severity_score": 9.0}],
                            "vuln_count": 1,
                        },
                        {"port": 22, "protocol": "tcp", "service": "ssh", "vulnerabilities": []},
                    ],
                }
            ]
        },
    }
