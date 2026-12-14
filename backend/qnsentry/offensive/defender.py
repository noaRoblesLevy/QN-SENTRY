"""The defender view of an offensive run (#109, docs 12.11 item 12): the blue-team half.

For every executed attack step this says what a defender of the lab would have seen: which log
source records it, an example of the line it leaves there, the detection rule that would raise an
alert on it, and how visible the step is with the logging the lab has by default. Together with
the remediation in attack.py this closes the red/blue loop: what was done, how it shows up, and
how to stop it.

The view is looked up per step first and per ATT&CK technique second, because two steps with the
same technique can look completely different to a defender. Both SQL injection steps are T1190,
but the login bypass sends its payload in a POST body, which a web access log does not record,
while the UNION in the employee search sits in the query string, which it does. A step without its
own entry falls back to its technique, and an unknown technique to a safe generic entry, so the
report never breaks and never invents a log line.

The example lines use the Werkzeug access-log format the dev portal writes and the documentation
address 203.0.113.7 (TEST-NET-3) for the attacker. This is the expected view with default logging,
not a capture from a run; the captured lab logs are the follow-up PR.
"""

from dataclasses import dataclass

# How visible a step is with the logging the lab has by default (no WAF, no auditd, no SIEM rules).
LOGGED = "logged"  # the attack itself is in a default log and a simple rule catches it
PARTIAL = "partial"  # a default log has a trace, but it looks like normal use without correlation
NOT_LOGGED = "not_logged"  # nothing in the default logs; needs extra logging to be seen

VISIBILITY_LABELS = {
    LOGGED: "Logged",
    PARTIAL: "Partly visible",
    NOT_LOGGED: "Not logged",
}

# The attacker's address in the example lines (RFC 5737 documentation range)
ATTACKER_IP = "203.0.113.7"


@dataclass(frozen=True)
class DefenderView:
    log_source: str  # where the step shows up, with the ATT&CK data source id
    example: str  # an example line the step leaves in that source
    detection: str  # the rule a defender would write to alert on it
    visibility: str  # LOGGED, PARTIAL or NOT_LOGGED with default logging


def _access(request: str, status: int = 200, time: str = "14/Dec/2026 10:21:07") -> str:
    return f'{ATTACKER_IP} - - [{time}] "{request} HTTP/1.1" {status} -'


# The detection rule for the password-guessing step (T1110). The portal answers a wrong password
# with 200, so the access log cannot tell a failure from a success: a rule can only count POST
# /login requests. The guess list is short (admin123 is the 4th guess), so the threshold decides
# whether this run is caught at all.
# A common threshold like "more than 10 a minute" would miss this run, so the rule is set low and
# made precise by logging failures in the application.
_BRUTE_FORCE_DETECTION = (
    "The portal answers a wrong password with 200, so failures do not stand out by status code. "
    "From the access log alone, alert on more than 3 POST /login requests from one address within "
    "60 seconds: a common threshold of 10 would miss this run. Better, log failed logins in the "
    "application and alert on 3 failures for one account within 5 minutes, from any address, so "
    "slow or distributed guessing is caught too."
)


# Per step name. A step has two names: the catalog name the planner shows (chain.py) and the name
# its StepResult stores (exploits/*.py); for four steps they differ, so both are listed.
_STEPS: dict[str, DefenderView] = {
    "SQL injection login bypass": DefenderView(
        "Web server access log (DS0015 Application Log)",
        _access("POST /login"),
        "The payload is in the POST body, which the access log does not record: the line is a normal "
        "login. Log failed and successful logins in the application with the submitted username, and "
        "alert on quotes, comment markers (--, #) or SQL keywords in a username; alert on an admin "
        "login from an address never seen for that account.",
        PARTIAL,
    ),
    "SQL injection data extraction": DefenderView(
        "Web server access log (DS0015 Application Log)",
        _access("GET /search?q=zzz%27+UNION+SELECT+value,+name,+%27%27+FROM+secrets+--+"),
        "Alert on SQL keywords in a decoded query string (UNION SELECT, ' OR, --, /*), as in the "
        "SigmaHQ rule for SQL injection strings in access logs. One hit is enough: no normal search "
        "contains UNION SELECT.",
        LOGGED,
    ),
    "Admin password guessing": DefenderView(
        "Web server access log (DS0015 Application Log)",
        _access("POST /login") + "  (x4 within 1 second: admin123 is the 4th guess)",
        _BRUTE_FORCE_DETECTION,
        PARTIAL,
    ),
    "Command injection on the legacy diagnostics tool": DefenderView(
        "Web server access log (DS0015) and process creation (DS0009 Process)",
        _access("GET /admin/diagnostics?host=127.0.0.1%3Bid"),
        "Alert on shell metacharacters (; | && ` $() in the host parameter of the diagnostics tool. "
        "On the host, alert on a shell (sh, bash) spawned by the web server process that runs "
        "anything other than ping (auditd or Sysmon for Linux execve events).",
        LOGGED,
    ),
    "Privilege escalation via sudo misconfiguration": DefenderView(
        "sudo in the auth log (DS0017 Command) and process creation (DS0009 Process)",
        "sudo: appuser : PWD=/app ; USER=root ; COMMAND=/usr/local/bin/python3 -c ...",
        "Alert on sudo run by a service account, and on any process running as root whose parent is "
        "the web server. The container has no syslog, so the sudo line is lost by default: forward "
        "auth logs or enable auditd. The access log still shows the injected command.",
        PARTIAL,
    ),
    "Root-only loot collection": DefenderView(
        "File access (DS0022 File)",
        "type=PATH name=/root/flag.txt ... uid=0 comm=python3  (with an auditd watch on the file)",
        "Put an auditd watch (-w /root/flag.txt -p r) on sensitive files and alert on reads by any "
        "process that is not the expected owner. Without that watch the read leaves no trace.",
        NOT_LOGGED,
    ),
    "Internal service discovery through the portal": DefenderView(
        "Web server access log (DS0015) and internal network traffic (DS0029 Network Traffic)",
        _access("GET /admin/healthcheck?url=http://internal-host:8000/"),
        "Alert on the health check being called with a URL outside its fixed list, and on bursts of "
        "health checks to different hosts or ports (the step tries 4 hosts x 3 ports). On the "
        "internal network, alert on the portal connecting to a host it never talks to.",
        LOGGED,
    ),
    "Internal loot collection through the portal": DefenderView(
        "Web server access log (DS0015) and internal network traffic (DS0029 Network Traffic)",
        _access("GET /admin/healthcheck?url=http://internal-host:8000/", time="14/Dec/2026 10:21:41"),
        "The internal host keeps no request log by design (GDPR), so the only trace is the portal's "
        "health-check line, identical to the discovery step. Log at the network layer instead: alert "
        "on the portal reading an internal service it has no reason to read, and keep those logs "
        "centrally so they survive a compromise of the edge.",
        PARTIAL,
    ),
}
_ALIASES = {
    "SQL injection data exfiltration": "SQL injection data extraction",
    "Weak password guessing": "Admin password guessing",
    "Internal service discovery via the dev portal": "Internal service discovery through the portal",
    "Loot collection on the internal host via the portal": "Internal loot collection through the portal",
}
STEPS: dict[str, DefenderView] = {**_STEPS, **{alias: _STEPS[name] for alias, name in _ALIASES.items()}}

# Per ATT&CK technique: the fallback for a step without its own entry.
TECHNIQUES: dict[str, DefenderView] = {
    "T1595": DefenderView(
        "Web server and firewall logs (DS0029 Network Traffic)",
        _access("GET /.env", 404),
        "Alert on many 404s or many ports from one address in a short time; scanners are noisy.",
        LOGGED,
    ),
    "T1190": STEPS["SQL injection data extraction"],
    "T1110": STEPS["Admin password guessing"],
    "T1078": DefenderView(
        "Authentication log (DS0028 Logon Session)",
        "login ok user=admin src=203.0.113.7 (first login from this address)",
        "A valid login looks normal. Alert on logins that are new for the account: new address, "
        "device or time of day.",
        PARTIAL,
    ),
    "T1059": STEPS["Command injection on the legacy diagnostics tool"],
    "T1068": STEPS["Privilege escalation via sudo misconfiguration"],
    "T1005": STEPS["Root-only loot collection"],
    "T1046": STEPS["Internal service discovery through the portal"],
    "T1090": STEPS["Internal loot collection through the portal"],
    "T1021": DefenderView(
        "Authentication log on the internal host (DS0028 Logon Session)",
        "sshd: Accepted password for root from 172.20.0.2 port 51122 ssh2",
        "Alert on remote logins between servers that never log in to each other, and on password "
        "logins where only keys are expected.",
        LOGGED,
    ),
}

_FALLBACK = DefenderView(
    "Unknown",
    "",
    "This step is not in the defender knowledge base yet. Work out which log source records it "
    "before sharing the report.",
    NOT_LOGGED,
)


def view(step_name: str, technique_id: str) -> DefenderView:
    """The defender view of a step: its own entry, else its technique's, else a safe fallback."""
    return STEPS.get(step_name) or TECHNIQUES.get(technique_id) or _FALLBACK


def coverage(steps: list[tuple[str, str]]) -> dict[str, int]:
    """How many of the given (step name, technique id) pairs fall in each visibility level."""
    counts = {LOGGED: 0, PARTIAL: 0, NOT_LOGGED: 0}
    for name, technique_id in steps:
        counts[view(name, technique_id).visibility] += 1
    return counts
