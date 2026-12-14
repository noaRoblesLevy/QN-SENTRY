"""The catalog of steps an offensive run may execute (#101, #103).

The planner (#103) chooses the next step from this catalog only: it never writes an exploit,
a URL or a parameter. Every step is pinned to the run's lab target by the code below, so the
most a planner can do is pick another step from this list, or stop.

The catalog is in kill-chain order: initial access on the dev portal (#104), then the pivot into
the internal network (#105). The rule planner walks it in this order.
"""

from dataclasses import dataclass

from qnsentry.offensive.executor import Step
from qnsentry.offensive.exploits import pivot, web_app


@dataclass(frozen=True)
class CatalogEntry:
    step: Step
    # What the step does and what it needs, in one sentence: shown to the planner model
    purpose: str
    # A foothold step gives access to the portal; the pivot steps go through that access
    foothold: bool


def catalog(*, timeout: float = 10.0) -> list[CatalogEntry]:
    return [
        CatalogEntry(
            Step(
                "SQL injection login bypass",
                "T1190",
                lambda target: web_app.sqli_login_bypass(target.base_url, timeout=timeout),
            ),
            "Logs in to the dev portal without a password through SQL injection in the login form.",
            foothold=True,
        ),
        CatalogEntry(
            Step(
                "SQL injection data extraction",
                "T1190",
                lambda target: web_app.sqli_extract_secret(target.base_url, timeout=timeout),
            ),
            "Reads data out of the portal database with a UNION injection in the employee search.",
            foothold=True,
        ),
        CatalogEntry(
            Step(
                "Admin password guessing",
                "T1110",
                lambda target: web_app.guess_admin_password(target.base_url, timeout=timeout),
            ),
            "Tries a short list of weak passwords against the portal's admin account.",
            foothold=True,
        ),
        CatalogEntry(
            Step(
                "Internal service discovery through the portal",
                "T1046",
                lambda target: pivot.discover_internal_services(target.base_url, target.loot, timeout=timeout),
            ),
            "Uses the admin health check of the portal to find services on the internal network.",
            foothold=False,
        ),
        CatalogEntry(
            Step(
                "Internal loot collection through the portal",
                "T1090",
                lambda target: pivot.collect_internal_loot(target.base_url, target.loot, timeout=timeout),
            ),
            "Uses the same health check as a proxy to read data from a discovered internal service.",
            foothold=False,
        ),
    ]


def default_chain(*, timeout: float = 10.0) -> list[Step]:
    """Every catalog step in kill-chain order."""
    return [entry.step for entry in catalog(timeout=timeout)]


def step_named(steps: list[Step], name: str, technique: str) -> Step | None:
    """The step called `name` with ATT&CK id `technique`, or None when the catalog has no such step."""
    return next((step for step in steps if (step.name, step.technique) == (name, technique)), None)
