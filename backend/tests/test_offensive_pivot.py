"""Pivot steps through the dev portal's health check (#105).

A small stdlib server stands in for the dev portal: a login that is injectable and sets an
admin session, and an admin-only health check that "fetches" URLs from a fake internal
network (a dict), so no Docker lab is needed. The real portal's SSRF is proven separately by
testenv/vm/vuln-app/test_vuln_app.py.
"""

import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from qnsentry.offensive.exploits.base import login_form
from qnsentry.offensive.exploits.pivot import collect_internal_loot, discover_internal_services
from qnsentry.offensive.executor import Step, Target, execute
from qnsentry.offensive.authorization import Authorization

FLAG = "QN-SENTRY{unit_test_pivot_flag}"
INTERNAL = {"http://internal-host:8000/": f'{{"flag": "{FLAG}"}}'}


def make_handler(logins: list[dict]):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, text: str, cookie: str | None = None) -> None:
            body = text.encode()
            self.send_response(status)
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(length).decode()).items()}
            logins.append(form)
            user, password = form.get("username", ""), form.get("password", "")
            # Same outcome as the injectable SQL: the real password or the comment bypass
            if (user == "admin" and password == "admin123") or user.startswith("admin' --"):
                self._send(200, "Welcome admin (admin)", cookie="session=admin; Path=/")
            else:
                self._send(200, "Invalid username or password")

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if "session=admin" not in (self.headers.get("Cookie") or ""):
                self._send(403, "Admins only")
                return
            url = urllib.parse.parse_qs(parsed.query).get("url", [""])[0]
            if url in INTERNAL:
                self._send(200, f"UP 200\n{INTERNAL[url]}")
            else:
                self._send(200, "DOWN [Errno -2] Name or service not known\n")

        def log_message(self, *_args: object) -> None:
            pass

    return Handler


@pytest.fixture
def portal():
    logins: list[dict] = []
    server = HTTPServer(("127.0.0.1", 0), make_handler(logins))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", logins
    finally:
        server.shutdown()
        server.server_close()


def test_login_form_uses_the_stolen_password_when_there_is_one():
    form = login_form({"username": "admin", "password": "admin123"})

    assert form == {"username": "admin", "password": "admin123"}


def test_login_form_falls_back_to_the_injection_without_a_password():
    form = login_form({})

    assert form["username"].startswith("admin' --")


def test_discovery_finds_only_the_internal_service_that_answers(portal):
    url, _ = portal

    result = discover_internal_services(url, {"username": "admin", "password": "admin123"})

    assert result.success
    assert result.technique == "T1046"
    assert result.detail["internal_services"] == ["http://internal-host:8000/"]


def test_discovery_without_any_answer_fails(portal):
    url, _ = portal

    result = discover_internal_services(url, {}, hosts=["nothing-here"], ports=[80])

    assert not result.success
    assert "no internal service" in result.evidence


def test_loot_step_recovers_the_pivot_flag(portal):
    url, _ = portal

    result = collect_internal_loot(url, {"internal_services": ["http://internal-host:8000/"]})

    assert result.success
    assert result.detail["pivot_flag"] == FLAG


def test_loot_step_needs_discovery_first(portal):
    url, _ = portal

    result = collect_internal_loot(url, {})

    assert not result.success
    assert "discovery" in result.evidence


def test_steps_fail_cleanly_when_the_portal_is_unreachable():
    dead = "http://127.0.0.1:1"

    for result in (
        discover_internal_services(dead, {}, timeout=2),
        collect_internal_loot(dead, {"internal_services": ["http://internal-host:8000/"]}, timeout=2),
    ):
        assert not result.success
        assert result.evidence.startswith("could not reach the target")


def test_full_chain_through_the_executor_reuses_the_guessed_password(portal):
    url, logins = portal

    def guessed(target):
        from qnsentry.offensive.exploits.base import StepResult

        return StepResult("guess", "T1110", True, "ok", {"username": "admin", "password": "admin123"})

    steps = [
        Step("guess", "T1110", guessed),
        Step("discover", "T1046", lambda t: discover_internal_services(t.base_url, t.loot)),
        Step("loot", "T1090", lambda t: collect_internal_loot(t.base_url, t.loot)),
    ]
    outcome = execute(steps, Target(url), authorize=lambda: Authorization(True, ""))

    assert outcome.completed
    assert [r.success for r in outcome.results] == [True, True, True]
    assert outcome.results[-1].detail["pivot_flag"] == FLAG
    # The chain logged in with the stolen password, not with the noisy injection
    assert all(form["password"] == "admin123" for form in logins)
