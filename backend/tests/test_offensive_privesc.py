"""Post-exploitation on the portal's own host: shell, privesc, root loot (#105).

A small stdlib server stands in for the dev portal: the usual injectable login, plus an
admin-only "/admin/diagnostics" that fakes the output of the injected shell command instead
of really running one, so no Docker lab or real sudo setup is needed. The real portal's
command injection and sudo misconfiguration are proven separately by
testenv/vm/vuln-app/test_vuln_app.py and the Dockerfile.
"""

import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from qnsentry.offensive.authorization import Authorization
from qnsentry.offensive.executor import Step, Target, execute
from qnsentry.offensive.exploits.privesc import (
    collect_root_loot,
    command_injection_shell,
    escalate_via_sudo_misconfig,
)

FLAG = "QN-SENTRY{unit_test_root_flag}"
MARKER = "QNSENTRY-DIAG-OUTPUT"


def _fake_diagnostics(injected: str) -> str:
    """What the real diagnostics tool's shell would print for `injected`, faked."""
    if MARKER not in injected:
        return "ping: bad address\n"
    tail = injected.split(MARKER, 1)[1].lstrip("; ").strip()
    if "flag.txt" in tail:
        return f"{MARKER}\n{FLAG}\n"
    if "geteuid" in tail:
        return f"{MARKER}\n0\n"
    if tail == "id":
        return f"{MARKER}\nuid=1000(appuser) gid=1000(appuser)\n"
    return f"{MARKER}\n"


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
            if (user == "admin" and password == "admin123") or user.startswith("admin' --"):
                self._send(200, "Welcome admin (admin)", cookie="session=admin; Path=/")
            else:
                self._send(200, "Invalid username or password")

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if "session=admin" not in (self.headers.get("Cookie") or ""):
                self._send(403, "Admins only")
                return
            if parsed.path != "/admin/diagnostics":
                self._send(404, "Not found")
                return
            host = urllib.parse.parse_qs(parsed.query).get("host", [""])[0]
            self._send(200, _fake_diagnostics(host))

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


def test_command_injection_proves_execution(portal):
    url, _ = portal

    result = command_injection_shell(url, {"username": "admin", "password": "admin123"})

    assert result.success
    assert result.technique == "T1059"
    assert "uid=" in result.evidence
    assert result.detail == {"legacy_shell": True}


def test_command_injection_fails_without_an_admin_session(portal):
    url, _ = portal

    result = command_injection_shell(url, {"username": "admin", "password": "wrong"})

    assert not result.success
    assert "admin session" in result.evidence


def test_privesc_needs_a_shell_first(portal):
    url, _ = portal

    result = escalate_via_sudo_misconfig(url, {"username": "admin", "password": "admin123"})

    assert not result.success
    assert "injection step first" in result.evidence


def test_privesc_succeeds_with_the_sudo_misconfiguration(portal):
    url, _ = portal

    result = escalate_via_sudo_misconfig(url, {"username": "admin", "password": "admin123", "legacy_shell": True})

    assert result.success
    assert result.technique == "T1068"
    assert "root" in result.evidence
    assert result.detail == {"root_on_legacy_shell": True}


def test_loot_needs_privilege_escalation_first(portal):
    url, _ = portal

    result = collect_root_loot(url, {"username": "admin", "password": "admin123", "legacy_shell": True})

    assert not result.success
    assert "privilege escalation step first" in result.evidence


def test_loot_recovers_the_root_only_flag(portal):
    url, _ = portal

    result = collect_root_loot(
        url, {"username": "admin", "password": "admin123", "legacy_shell": True, "root_on_legacy_shell": True}
    )

    assert result.success
    assert result.technique == "T1005"
    assert result.detail["root_flag"] == FLAG


def test_steps_fail_cleanly_when_the_portal_is_unreachable():
    dead = "http://127.0.0.1:1"
    loot = {"legacy_shell": True, "root_on_legacy_shell": True}

    for result in (
        command_injection_shell(dead, {}, timeout=2),
        escalate_via_sudo_misconfig(dead, loot, timeout=2),
        collect_root_loot(dead, loot, timeout=2),
    ):
        assert not result.success
        assert result.evidence.startswith("could not reach the target")


def test_full_chain_through_the_executor_escalates_and_recovers_the_flag(portal):
    url, logins = portal

    def guessed(target):
        from qnsentry.offensive.exploits.base import StepResult

        return StepResult("guess", "T1110", True, "ok", {"username": "admin", "password": "admin123"})

    steps = [
        Step("guess", "T1110", guessed),
        Step("shell", "T1059", lambda t: command_injection_shell(t.base_url, t.loot)),
        Step("privesc", "T1068", lambda t: escalate_via_sudo_misconfig(t.base_url, t.loot)),
        Step("loot", "T1005", lambda t: collect_root_loot(t.base_url, t.loot)),
    ]
    outcome = execute(steps, Target(url), authorize=lambda: Authorization(True, ""))

    assert outcome.completed
    assert [r.success for r in outcome.results] == [True, True, True, True]
    assert outcome.results[-1].detail["root_flag"] == FLAG
    # The chain logged in with the stolen password every time, not with the noisy injection
    assert all(form["password"] == "admin123" for form in logins)
