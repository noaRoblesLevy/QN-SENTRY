"""The steps an offensive run executes, in order (#101).

Until the AI planner exists (#103/#108), every run executes this fixed chain against the lab:
initial access on the dev portal (#104), then the pivot into the internal network (#105). The
planner will later choose and order steps from the scan findings; the run job takes any list
of Steps, so it does not change when the planner arrives.
"""

from qnsentry.offensive.executor import Step
from qnsentry.offensive.exploits import pivot, web_app


def default_chain(*, timeout: float = 10.0) -> list[Step]:
    return [
        Step(
            "SQL injection login bypass",
            "T1190",
            lambda target: web_app.sqli_login_bypass(target.base_url, timeout=timeout),
        ),
        Step(
            "SQL injection data extraction",
            "T1190",
            lambda target: web_app.sqli_extract_secret(target.base_url, timeout=timeout),
        ),
        Step(
            "Admin password guessing",
            "T1110",
            lambda target: web_app.guess_admin_password(target.base_url, timeout=timeout),
        ),
        Step(
            "Internal service discovery through the portal",
            "T1046",
            lambda target: pivot.discover_internal_services(target.base_url, target.loot, timeout=timeout),
        ),
        Step(
            "Internal loot collection through the portal",
            "T1090",
            lambda target: pivot.collect_internal_loot(target.base_url, target.loot, timeout=timeout),
        ),
    ]
