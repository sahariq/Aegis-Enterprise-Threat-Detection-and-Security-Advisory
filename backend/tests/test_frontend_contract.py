"""Every address the dashboard calls must exist on the server."""

import re
from pathlib import Path

import pytest
from starlette.routing import Match

from backend.ids.serve.app import app

SOURCE = Path(__file__).resolve().parents[2] / "frontend_react" / "src"
ADDRESS = re.compile(r"""["'`](/(?:api|ws)/[^"'`?\s]*)""")


def _addresses() -> list[str]:
    files = (path for path in SOURCE.rglob("*") if path.suffix in {".ts", ".tsx", ".js", ".jsx"})
    found = {match for path in files for match in ADDRESS.findall(path.read_text(encoding="utf-8"))}
    return sorted(re.sub(r"\$\{[^}]*\}", "x", address) for address in found)


def _exists(address: str) -> bool:
    kind = "websocket" if address.startswith("/ws/") else "http"
    scope = {"type": kind, "path": address, "method": "GET", "headers": []}
    return any(route.matches(scope)[0] is not Match.NONE for route in app.router.routes)


@pytest.mark.skipif(not SOURCE.exists(), reason="the dashboard source is not here")
def test_the_dashboard_only_calls_existing_endpoints():
    addresses = _addresses()
    assert len(addresses) > 10
    assert [address for address in addresses if not _exists(address)] == []
