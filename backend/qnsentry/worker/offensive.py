"""The offensive run job (#101, docs 12.4, 12.7 and 12.8).

A separate job type from a scan: the API creates an OffensiveRun only after a human confirmed
the attack, and queues `run_offensive`. The job executes the chain through the executor
(#102), which asks the kill switch and the authorization gate (#100) before every step. This
module supplies the live facts for both:

- the kill switch is the run's kill_requested_at, re-read from the database before each step;
- the gate gets the domain as it is in the database now and a FRESH DNS lookup of the
  ownership record, so a pulled record or a cleared lab_target stops the run mid-way.

Every step result is stored the moment the step ends.
"""

import logging
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, datetime

from sqlalchemy import update
from sqlalchemy.orm import Session

from qnsentry import verification
from qnsentry.db import models
from qnsentry.db.models import OffensiveRunStatus
from qnsentry.db.session import SessionLocal
from qnsentry.offensive.authorization import Authorization, authorize_offensive
from qnsentry.offensive.chain import default_chain
from qnsentry.offensive.executor import Step, Target, execute
from qnsentry.worker.celery_app import celery_app

logger = logging.getLogger(__name__)

LOOKUP_FAILED = (
    "The ownership TXT record could not be looked up, so the run stopped: an attack never "
    "continues without a fresh proof of ownership."
)
CRASHED = "The offensive run stopped because of an unexpected error."
WORKER_STOPPED = "The worker stopped during this run. Start a new run."


def now() -> datetime:
    return datetime.now(UTC)


def record_present(domain: models.Domain) -> bool:
    """The ownership record is on the domain now. Raises VerificationLookupFailed on DNS trouble."""
    records = verification.txt_records(domain.name)
    return verification.has_verification_record(records, domain.verification_record)


@celery_app.task
def run_offensive(run_id: int) -> None:
    with SessionLocal() as db:
        if not claim_run(db, run_id):
            handle_unclaimed_run(db, run_id)
            return
        run = db.get(models.OffensiveRun, run_id)
        try:
            run_chain(db, run, default_chain())
        except Exception:
            logger.exception("Offensive run %s failed", run_id)
            db.rollback()
            run.finish(OffensiveRunStatus.FAILED, CRASHED)
            db.commit()


def claim_run(db: Session, run_id: int) -> bool:
    """Queued -> running in one statement, so a run delivered twice runs once (as claim_scan)."""
    result = db.execute(
        update(models.OffensiveRun)
        .where(models.OffensiveRun.id == run_id, models.OffensiveRun.status == OffensiveRunStatus.QUEUED)
        .values(status=OffensiveRunStatus.RUNNING, started_at=now())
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
        run.finish(OffensiveRunStatus.FAILED, WORKER_STOPPED)
        db.commit()
    else:
        logger.info("Offensive run %s is already %s, not running it again", run_id, run.status)


def run_chain(
    db: Session,
    run: models.OffensiveRun,
    steps: list[Step],
    *,
    lookup: Callable[[models.Domain], bool] = record_present,
) -> None:
    """Execute `steps` for `run`, storing each result, and end the run with its outcome."""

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

    def store(result) -> None:
        db.add(models.OffensiveStep(run=run, **asdict(result)))
        db.commit()

    outcome = execute(
        steps, Target(base_url=run.target_url), authorize=authorize, killed=killed, on_result=store
    )
    if outcome.completed:
        run.finish(OffensiveRunStatus.COMPLETED)
    else:
        run.finish(OffensiveRunStatus.STOPPED, outcome.stopped_reason)
    db.commit()
