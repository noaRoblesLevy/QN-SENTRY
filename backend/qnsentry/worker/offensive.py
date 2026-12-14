"""The offensive run job (#101, #107, docs 12.4, 12.7 and 12.8).

A separate job type from a scan, and one step at a time: the API creates an OffensiveRun only
after a human confirmed the attack, and the run then waits (awaiting_approval) until a human
approves its next step. Only then is `run_offensive` queued, and it executes exactly that one
step through the executor (#102) and pauses the run again. No worker is held while a human
decides, and a worker restart never resumes an attack on its own.

Before the step the executor asks the kill switch and the authorization gate (#100); this
module supplies the live facts for both:

- the kill switch is the run's kill_requested_at, re-read from the database;
- the gate gets the domain as it is in the database now and a FRESH DNS lookup of the
  ownership record, so a pulled record or a cleared lab_target stops the run.

The step result is stored the moment the step ends, and every outcome goes to the audit log.

After the step the planner (#103) chooses the next one from the scan findings and the results so
far, and it is appended to the run's plan for a human to approve, or the planner ends the run.
The plan therefore grows by one step at a time, and what a human approves is still exactly the
step the worker runs.
"""

import logging
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, datetime

from sqlalchemy import func, update
from sqlalchemy.orm import Session

from qnsentry import verification
from qnsentry.config import settings
from qnsentry.db import models
from qnsentry.db.audit import WORKER, record
from qnsentry.db.models import AuditAction, OffensiveRunStatus
from qnsentry.db.session import SessionLocal
from qnsentry.offensive.authorization import Authorization, authorize_offensive
from qnsentry.offensive.chain import catalog, default_chain, step_named
from qnsentry.offensive.executor import KILLED, Step, Target, execute
from qnsentry.offensive.exploits.base import StepResult
from qnsentry.offensive.ollama import OllamaModel
from qnsentry.offensive.planner import FindingFact, PlanDecision, PlannerModel, StepFact, plan_next
from qnsentry.worker.celery_app import celery_app

logger = logging.getLogger(__name__)

LOOKUP_FAILED = (
    "The ownership TXT record could not be looked up, so the run stopped: an attack never "
    "continues without a fresh proof of ownership."
)
CRASHED = "The offensive run stopped because of an unexpected error."
WORKER_STOPPED = "The worker stopped during this run. Start a new run."
PLAN_CHANGED = (
    "The approved step is not the step the worker would run (the plan changed), so nothing "
    "was executed. Start a new run."
)


def now() -> datetime:
    return datetime.now(UTC)


def record_present(domain: models.Domain) -> bool:
    """The ownership record is on the domain now. Raises VerificationLookupFailed on DNS trouble."""
    records = verification.txt_records(domain.name)
    return verification.has_verification_record(records, domain.verification_record)


def finish(db: Session, run: models.OffensiveRun, status: OffensiveRunStatus, reason: str | None = None) -> None:
    """End `run` and write the end to the audit log (the caller commits)."""
    run.finish(status, reason)
    record(db, AuditAction.RUN_FINISHED, operator=WORKER, run=run, result=status.value, detail=reason or "")


@celery_app.task
def run_offensive(run_id: int) -> None:
    """Execute the approved next step of offensive run `run_id`."""
    with SessionLocal() as db:
        if not claim_run(db, run_id):
            handle_unclaimed_run(db, run_id)
            return
        run = db.get(models.OffensiveRun, run_id)
        try:
            run_approved_step(db, run, default_chain())
        except Exception:
            logger.exception("Offensive run %s failed", run_id)
            db.rollback()
            finish(db, run, OffensiveRunStatus.FAILED, CRASHED)
            db.commit()


def claim_run(db: Session, run_id: int) -> bool:
    """Queued -> running in one statement, so a step delivered twice runs once (as claim_scan)."""
    result = db.execute(
        update(models.OffensiveRun)
        .where(models.OffensiveRun.id == run_id, models.OffensiveRun.status == OffensiveRunStatus.QUEUED)
        # started_at is when the first step started; later steps keep it
        .values(status=OffensiveRunStatus.RUNNING, started_at=func.coalesce(models.OffensiveRun.started_at, now()))
    )
    db.commit()
    return result.rowcount == 1


def handle_unclaimed_run(db: Session, run_id: int) -> None:
    run = db.get(models.OffensiveRun, run_id)
    if run is None:
        logger.warning("Offensive run %s does not exist", run_id)
    elif run.status == OffensiveRunStatus.RUNNING:
        # Redelivered because the worker running it died. Never resume an attack on its own:
        # end it, a human starts a new run (and confirms again)
        logger.warning("Offensive run %s was interrupted, marking it failed", run_id)
        finish(db, run, OffensiveRunStatus.FAILED, WORKER_STOPPED)
        db.commit()
    else:
        logger.info("Offensive run %s is %s, not running a step", run_id, run.status)


def loot_of(run: models.OffensiveRun) -> dict:
    """What the run's earlier successful steps learned, in order, for the next step.

    The executor keeps loot in memory during one call, but each step is now its own job, so the
    loot is rebuilt from the stored steps (later steps win, as in the executor)."""
    loot: dict = {}
    for stored in run.steps:
        if stored.success:
            loot.update(stored.detail)
    return loot


def findings_of(domain: models.Domain) -> list[FindingFact]:
    """The findings of the domain's newest finished scan (a scan has a risk score once it ends)."""
    scan = next((scan for scan in domain.scans if scan.risk_score is not None), None)
    if scan is None:
        return []
    return [FindingFact(str(f.severity), f.module, f.title, f.asset) for f in scan.findings]


def history_of(run: models.OffensiveRun) -> list[StepFact]:
    return [StepFact(s.step, s.technique, s.success, s.evidence) for s in run.steps]


def planner_model() -> PlannerModel | None:
    """The configured Ollama model, or None for the rule planner (#108)."""
    if not settings.ollama_url:
        return None
    return OllamaModel(settings.ollama_url, settings.ollama_model, timeout=settings.ollama_timeout_seconds)


def plan_next_step(domain: models.Domain, target_url: str, history: list[StepFact]) -> PlanDecision:
    """The planner's next step for a run against `target_url` of `domain` (#103)."""
    return plan_next(catalog(), findings_of(domain), history, target=target_url, model=planner_model())


def plan_for_run(run: models.OffensiveRun) -> PlanDecision:
    return plan_next_step(run.domain, run.target_url, history_of(run))


def record_plan(db: Session, decision: PlanDecision, *, operator: str, run: models.OffensiveRun) -> None:
    """Write the planner's choice, and why, to the audit log (the caller commits)."""
    detail = f"{decision.planner}: "
    detail += f"{decision.step.name}. " if decision.step else "end the run. "
    detail += decision.justification
    if decision.note:
        detail += f" ({decision.note})"
    record(
        db,
        AuditAction.STEP_PLANNED,
        operator=operator,
        run=run,
        technique=decision.step.technique if decision.step else None,
        result="planned" if decision.step else "end",
        detail=detail,
    )


def planned_step(run: models.OffensiveRun, steps: list[Step]) -> Step | None:
    """The catalog step at run.next_step of the plan, but only if it is exactly the step the human approved."""
    if run.next_step >= len(run.plan):
        return None
    shown = run.plan[run.next_step]
    return step_named(steps, shown.get("name"), shown.get("technique"))


def run_approved_step(
    db: Session,
    run: models.OffensiveRun,
    steps: list[Step],
    *,
    lookup: Callable[[models.Domain], bool] = record_present,
    plan: Callable[[models.OffensiveRun], PlanDecision] = plan_for_run,
) -> None:
    """Execute the approved step run.next_step (one of the catalog `steps`), store it, then let
    the planner choose the next step for approval, or end the run."""
    step = planned_step(run, steps)
    if step is None:
        logger.error("Offensive run %s: approved step %s is not in the plan", run.id, run.next_step)
        finish(db, run, OffensiveRunStatus.FAILED, PLAN_CHANGED)
        db.commit()
        return

    def killed() -> bool:
        db.refresh(run)  # the kill switch is set by the API in another session
        return run.kill_requested_at is not None

    def authorize() -> Authorization:
        domain = run.domain
        db.refresh(domain)  # lab_target or permission may have been withdrawn meanwhile
        try:
            present = domain.verified and lookup(domain)
        except verification.VerificationLookupFailed:
            logger.warning("Ownership lookup failed during offensive run %s", run.id)
            return Authorization.refuse(LOOKUP_FAILED)
        verdict = authorize_offensive(
            domain, record_present=present, operator_confirmed=run.confirmed_at is not None
        )
        if domain.verified and not present:
            # The same withdrawal as start_scan and the preflight: the dashboard shows Verify again
            domain.verified_at = None
            db.commit()
        if not verdict.authorized:
            logger.warning("Offensive run %s refused before a step: %s", run.id, verdict.reason)
        return verdict

    def store(result: StepResult) -> None:
        db.add(models.OffensiveStep(run=run, **asdict(result)))
        record(
            db,
            AuditAction.STEP_EXECUTED,
            operator=WORKER,
            run=run,
            technique=result.technique,
            result="succeeded" if result.success else "failed",
            detail=f"{result.step}, approved by {run.approved_by}: {result.evidence}",
        )
        db.commit()

    target = Target(base_url=run.target_url, loot=loot_of(run))
    outcome = execute([step], target, authorize=authorize, killed=killed, on_result=store)

    if not outcome.results:
        # The kill switch or the gate stopped the step before anything was sent to the target
        record(
            db, AuditAction.STEP_BLOCKED, operator=WORKER, run=run, technique=step.technique,
            result="refused", detail=f"{step.name}: {outcome.stopped_reason}",
        )
    if outcome.stopped_reason:
        finish(db, run, OffensiveRunStatus.STOPPED, outcome.stopped_reason)
    elif killed():
        # Stopped while the step ran: it finished, but no further step may be approved
        finish(db, run, OffensiveRunStatus.STOPPED, KILLED)
    elif run.next_step + 1 < len(run.plan):
        # A run started before the planner (#103) stored its whole chain: keep to what was shown
        advance(run)
    else:
        decision = plan(run)
        record_plan(db, decision, operator=WORKER, run=run)
        if decision.step is None:
            finish(db, run, OffensiveRunStatus.COMPLETED)
        else:
            # A new list, not append: SQLAlchemy only sees a JSONB change when the value is replaced
            run.plan = [*run.plan, decision.plan_entry()]
            advance(run)
    db.commit()


def advance(run: models.OffensiveRun) -> None:
    """Make the next step of the plan wait for a new approval, by whoever gives it."""
    run.next_step += 1
    run.approved_by = None
    run.status = OffensiveRunStatus.AWAITING_APPROVAL
