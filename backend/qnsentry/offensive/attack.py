"""The MITRE ATT&CK knowledge base for the offensive report (#106, docs 12.5).

An offensive run stores each step with only its ATT&CK technique id (e.g. "T1190"). The report
turns that id into something a reader understands: the technique's name, the ATT&CK tactic it
belongs to, where it sits in the cyber kill chain (the management-facing view), and the
remediation, which is the blue-team half of the deliverable.

Keeping this here, separate from both the exploit steps and the PDF, means the steps stay about
attacking and the report stays about layout: the security knowledge (what a technique is, how to
defend against it) lives in one place and is reused by any view that needs it.

The techniques covered are the ones the chain can execute today plus the ones the design doc
(12.5) reserves for the deferred shell phase (#99 outdated service), so the report already reads
correctly when those steps land. An unknown id never breaks the report: `technique()` returns a
safe generic entry.
"""

from dataclasses import dataclass

# The Lockheed Martin cyber kill chain, in order. The report groups the management view by this,
# so a reader sees how far along the chain the attack reached. Not every stage is reached in the
# lab (there is no weaponization or installation step), but the order must be complete.
KILL_CHAIN = [
    "Reconnaissance",
    "Weaponization",
    "Delivery",
    "Exploitation",
    "Installation",
    "Command and Control",
    "Actions on Objectives",
]


@dataclass(frozen=True)
class Technique:
    """One MITRE ATT&CK technique as the report needs it."""

    id: str
    name: str
    tactic: str  # the ATT&CK tactic (the "why" column of the matrix)
    kill_chain: str  # one of KILL_CHAIN, for the management view
    remediation: str  # the blue-team half: how the lab owner would stop this step


TECHNIQUES: dict[str, Technique] = {
    "T1595": Technique(
        "T1595",
        "Active Scanning",
        "Reconnaissance",
        "Reconnaissance",
        "Scanning a public service is not itself an intrusion and cannot be fully blocked, but "
        "reduce what it reveals: close ports that need not be public, put rate limiting and "
        "fail2ban-style blocking in front of the edge, and alert on scan patterns so recon is at "
        "least seen.",
    ),
    "T1190": Technique(
        "T1190",
        "Exploit Public-Facing Application",
        "Initial Access",
        "Exploitation",
        "Use parameterised queries (prepared statements) everywhere so input can never change the "
        "query; this single fix closes the SQL injection. Add input validation, run the database "
        "account with least privilege so a leak stays small, and keep the framework patched.",
    ),
    "T1110": Technique(
        "T1110",
        "Brute Force",
        "Credential Access",
        "Exploitation",
        "Enforce strong, unique passwords and ban the default and common ones, so a short guess "
        "list cannot win. Lock the account or add an increasing delay after a few failed attempts, "
        "and require multi-factor authentication so a guessed password alone is not enough.",
    ),
    "T1078": Technique(
        "T1078",
        "Valid Accounts",
        "Initial Access",
        "Exploitation",
        "Credentials stolen earlier let an attacker log in normally and blend in. Rotate and revoke "
        "exposed credentials, require multi-factor authentication, and alert on logins that are "
        "new for the account (location, device, time).",
    ),
    "T1059": Technique(
        "T1059",
        "Command and Scripting Interpreter",
        "Execution",
        "Exploitation",
        "Never pass user input to a shell or interpreter; use safe library calls with argument "
        "lists instead of a command string. Run the service as an unprivileged user in a sandbox "
        "so a command, if one does run, can do little.",
    ),
    "T1068": Technique(
        "T1068",
        "Exploitation for Privilege Escalation",
        "Privilege Escalation",
        "Exploitation",
        "Patch the kernel and setuid binaries promptly, run services as unprivileged users, and use "
        "mandatory access control (AppArmor/SELinux) so a local exploit cannot reach root.",
    ),
    "T1046": Technique(
        "T1046",
        "Network Service Discovery",
        "Discovery",
        "Actions on Objectives",
        "The portal should never fetch arbitrary internal URLs on request (an SSRF): allow-list the "
        "hosts the health check may reach and reject private address ranges. Segment the network so "
        "a compromised edge host cannot see internal services it has no reason to reach.",
    ),
    "T1090": Technique(
        "T1090",
        "Proxy: Internal Proxy",
        "Command and Control",
        "Command and Control",
        "Stop the edge host being usable as a relay: fix the SSRF (allow-list, block private "
        "ranges), and restrict egress so it can only talk to the internal services it genuinely "
        "needs. Segmentation again limits what a relay can reach.",
    ),
    "T1021": Technique(
        "T1021",
        "Remote Services",
        "Lateral Movement",
        "Actions on Objectives",
        "Require multi-factor authentication and key-based access for SSH and other remote services, "
        "restrict which hosts may reach them with firewall rules, and segment the network so one "
        "compromised host cannot reach the rest.",
    ),
    "T1005": Technique(
        "T1005",
        "Data from Local System",
        "Collection",
        "Actions on Objectives",
        "Apply least privilege and data minimisation so a compromised service can read only what it "
        "needs, encrypt sensitive data at rest, and monitor for unusual bulk reads of local files.",
    ),
}

# What `technique()` returns for an id the knowledge base does not know yet. It keeps the report
# honest (it never invents a name) while still placing the step late in the chain and giving a
# non-empty remediation line, so an unmapped step is visible rather than silently dropped.
_FALLBACK_REMEDIATION = (
    "This technique is not in the knowledge base yet. Review it against the MITRE ATT&CK matrix "
    "and add the remediation before sharing the report."
)


def technique(technique_id: str) -> Technique:
    """The Technique for an ATT&CK id, or a safe generic entry for an unknown id."""
    known = TECHNIQUES.get(technique_id)
    if known is not None:
        return known
    return Technique(technique_id, technique_id, "Unknown", "Actions on Objectives", _FALLBACK_REMEDIATION)
