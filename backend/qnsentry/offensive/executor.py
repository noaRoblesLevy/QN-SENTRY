"""The executor: runs a sequence of offensive steps against one lab target (#102, docs 12.6).

It turns the loose step functions of #104 into one runner with three guarantees:

- the authorization gate (#100) is asked again before EVERY step, not only at the start, so a
  withdrawn TXT record or a missing confirmation stops the run mid-way (docs 12.8);
- a kill switch is checked before every step, so an operator can stop a run at any time;
- a step that raises never crashes the run: the exception becomes a failed StepResult.

Like the gate, the executor is pure: it takes the gate check and the kill switch as callables
and does no DNS lookup and no database work itself. The offensive run job (#101) supplies
those callables (a fresh DNS lookup, the stored confirmation, a kill-switch flag), records the
results, and writes refusals to the audit log (#107).

Steps can be native Python (the #104 web steps) or wrap an external tool through `run_tool`,
the same subprocess pattern the scan modules use (attack_surface/ports.py).
"""

import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field, replace

from qnsentry.offensive.authorization import Authorization
from qnsentry.offensive.exploits.base import StepResult

KILLED = "The run was stopped with the kill switch."

# The prefix the steps use when the target does not answer (see exploits/web_app.py)
UNREACHABLE = "could not reach the target"


@dataclass
class Target:
    """What the steps attack, plus what earlier steps learned (loot) for later steps.

    `loot` is how a chain is built: the password guessing step stores the password it found,
    the pivot step (#105) reads it. The executor merges each successful step's `detail` in.
    """

    base_url: str
    loot: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Step:
    """One planned step: a name and ATT&CK id for the plan/HITL view, and the code to run."""

    name: str
    technique: str
    run: Callable[[Target], StepResult]


@dataclass
class RunOutcome:
    """Everything the executor did. `stopped_reason` is empty when every step ran."""

    results: list[StepResult] = field(default_factory=list)
    stopped_reason: str = ""

    @property
    def completed(self) -> bool:
        return not self.stopped_reason


def should_continue_after(result: StepResult) -> bool:
    """Decide whether the run goes on after `result`.

    A successful step always continues. A failed step continues too (the next technique may
    still work, which is what the ATT&CK report wants to show), except when the target could
    not be reached: then every later step would fail the same way, so the run stops.
    """
    if result.success:
        return True
    return not result.evidence.startswith(UNREACHABLE)


def execute(
    steps: list[Step],
    target: Target,
    *,
    authorize: Callable[[], Authorization],
    killed: Callable[[], bool] = lambda: False,
    on_result: Callable[[StepResult], None] = lambda result: None,
) -> RunOutcome:
    """Run `steps` in order against `target`, re-checking the kill switch and the gate before each.

    `on_result` is called with every result as soon as its step ends, so the run job (#101) can
    store it right away: the dashboard follows the run live, and a worker that dies mid-run
    keeps the steps it already did.
    """
    outcome = RunOutcome()
    for step in steps:
        # Kill switch first: an operator's stop wins over everything, without a DNS lookup
        if killed():
            outcome.stopped_reason = KILLED
            return outcome
        verdict = authorize()
        if not verdict.authorized:
            outcome.stopped_reason = verdict.reason
            return outcome
        try:
            result = step.run(target)
        except Exception as error:  # a broken step is a failed step, never a crashed run
            result = StepResult.failed(step.name, step.technique, f"the step raised an error: {error}")
        # The planned step's name is the one name of a step: the exploit functions use their own,
        # longer names, and a stored result under another name than the plan made the planner
        # offer the same step again ("tried" never matched), looping a run.
        result = replace(result, step=step.name)
        outcome.results.append(result)
        on_result(result)
        if result.success:
            target.loot.update(result.detail)
        if not should_continue_after(result):
            outcome.stopped_reason = f"Stopped: the target was unreachable during '{result.step}'."
            return outcome
    return outcome


def run_tool(command: list[str], *, timeout: float, stdin: str | None = None) -> str:
    """Run an external tool and return its stdout. Raises RuntimeError on any failure.

    The same contract as the scan modules' wrappers, so a tool step can let the error reach
    `execute`, which turns it into a failed StepResult with the message.
    """
    if shutil.which(command[0]) is None:
        raise RuntimeError(f"{command[0]} is not installed in the worker image")
    try:
        result = subprocess.run(command, input=stdin, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f"{command[0]} did not finish within {timeout:g} s") from error
    if result.returncode != 0:
        stderr = result.stderr.strip().splitlines()
        raise RuntimeError(f"{command[0]} failed: {stderr[-1] if stderr else f'exit code {result.returncode}'}")
    return result.stdout
