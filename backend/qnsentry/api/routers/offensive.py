"""The offensive phase's API surface (#100, #101).

Marking a lab target (by hand), the authorization preflight, and the offensive run itself:
starting one (only with a human confirmation and a passing gate), following it, stopping it,
and the global kill switch that stops every run at once.
"""

import logging
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, status
from kombu.exceptions import OperationalError as QueueUnavailable
from sqlalchemy import select
from sqlalchemy.orm import Session

from qnsentry.api.routers.domains import get_domain_or_404, record_present
from qnsentry.api.schemas import (
    AuthorizationOut,
    DomainOut,
    KillSwitchOut,
    LabTargetIn,
    OffensiveAuthorizeIn,
    OffensiveRunIn,
    OffensiveRunOut,
)
from qnsentry.db.models import Domain, OffensiveRun, OffensiveRunStatus
from qnsentry.db.session import get_db
from qnsentry.offensive.authorization import authorize_offensive
from qnsentry.offensive.executor import KILLED
from qnsentry.offensive.scope import lab_url_allowed
from qnsentry.worker.offensive import run_offensive

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["offensive"])


@router.put("/domains/{domain_id}/lab-target", response_model=DomainOut)
def set_lab_target(
    domain_id: int, payload: LabTargetIn, db: Session = Depends(get_db)
) -> Domain:
    """Mark the domain as a lab target we may actively attack, or unmark it (#100).

    This is the one switch that opens a domain to active exploitation, so it is set by hand
    and never as a side effect of anything else.
    """
    domain = get_domain_or_404(db, domain_id)
    if payload.lab_target and payload.lab_url is not None and not lab_url_allowed(domain.name, payload.lab_url):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"{payload.lab_url} is not part of the lab {domain.name}, so it may not be attacked.",
        )
    domain.lab_target = payload.lab_target
    # Unmarking also forgets where the lab was: a domain that is no longer a lab keeps nothing
    # an offensive run could aim at
    domain.lab_url = payload.lab_url if payload.lab_target else None
    db.commit()
    db.refresh(domain)
    logger.info("Domain %s lab_target set to %s", domain.name, payload.lab_target)
    return domain


@router.post("/domains/{domain_id}/offensive/authorize", response_model=AuthorizationOut)
def authorize(
    domain_id: int, payload: OffensiveAuthorizeIn, db: Session = Depends(get_db)
) -> AuthorizationOut:
    """Ask the gate whether `domain_id` may be actively attacked right now (#100).

    The caller (the offensive run of #101) calls this before the run and before every step.
    The fresh ownership check is done here, so the gate stays a pure decision, and a client
    that pulled the TXT record has its verification withdrawn exactly as a scan would (#48).
    Returns 200 with authorized=true/false; any refusal is logged for the audit trail (#107).
    """
    domain = get_domain_or_404(db, domain_id)

    # A fresh ownership check, but only for a verified domain: an unverified domain is refused
    # on "not verified" before the record ever matters, and this avoids a pointless DNS lookup
    # (and its 503) for a domain that could never be a target anyway.
    present = domain.verified and record_present(domain)

    # Ask the gate while the domain still reads as verified, so a pulled record surfaces as
    # OWNERSHIP_WITHDRAWN (the useful message), not the generic NOT_VERIFIED.
    decision = authorize_offensive(
        domain, record_present=present, operator_confirmed=payload.confirmed
    )

    # Then persist the withdrawal: a verified domain whose record is gone loses its
    # verification, exactly like start_scan does, so the dashboard shows Verify again.
    if domain.verified and not present:
        domain.verified_at = None
        db.commit()
    if not decision.authorized:
        logger.warning(
            "Offensive run refused for %s: %s", domain.name, decision.reason
        )
    return AuthorizationOut(authorized=decision.authorized, reason=decision.reason)


# A run whose worker died stays queued or running forever; after this long it no longer blocks
# a new run on the same domain (the chain takes seconds, a stuck run is stuck)
RUN_TIMEOUT = timedelta(minutes=30)


def get_run_or_404(db: Session, run_id: int) -> OffensiveRun:
    run = db.get(OffensiveRun, run_id)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Offensive run not found")
    return run


@router.post(
    "/domains/{domain_id}/offensive/runs",
    response_model=OffensiveRunOut,
    status_code=status.HTTP_201_CREATED,
)
def start_offensive_run(
    domain_id: int, payload: OffensiveRunIn, db: Session = Depends(get_db)
) -> OffensiveRun:
    """Start an offensive run against a lab target (#101). Only a human starts one.

    403 with the gate's reason when the attack is not authorized right now (the same fresh
    ownership check as the preflight), 409 when the lab has no URL or a run is already active.
    The worker asks the gate again before every step.
    """
    verdict = authorize(domain_id, OffensiveAuthorizeIn(confirmed=payload.confirmed), db)
    if not verdict.authorized:
        raise HTTPException(status.HTTP_403_FORBIDDEN, verdict.reason)

    domain = get_domain_or_404(db, domain_id)
    if not domain.lab_url:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Set the lab URL of this lab target before starting a run."
        )
    # Checked again, not only when the URL was set: the rule may have become stricter since
    if not lab_url_allowed(domain.name, domain.lab_url):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"{domain.lab_url} is not part of the lab {domain.name}, so it may not be attacked.",
        )

    started = datetime.now(UTC)
    for active in (run for run in domain.offensive_runs if run.active):
        if active.created_at >= started - RUN_TIMEOUT:
            raise HTTPException(
                status.HTTP_409_CONFLICT, "An offensive run is already active for this domain."
            )
        active.finish(OffensiveRunStatus.FAILED, "The run did not finish in time.")

    run = OffensiveRun(domain=domain, target_url=domain.lab_url, confirmed_at=started)
    db.add(run)
    db.commit()
    db.refresh(run)
    logger.warning("Offensive run %s started against %s (%s)", run.id, domain.name, run.target_url)

    try:
        run_offensive.delay(run.id)
    except QueueUnavailable as error:
        logger.exception("Could not queue offensive run %s", run.id)
        run.finish(OffensiveRunStatus.FAILED, "The run could not be queued.")
        db.commit()
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "The run could not be queued. Try again later."
        ) from error
    return run


@router.get("/domains/{domain_id}/offensive/runs", response_model=list[OffensiveRunOut])
def list_offensive_runs(domain_id: int, db: Session = Depends(get_db)) -> list[OffensiveRun]:
    """The domain's offensive runs, newest first."""
    return get_domain_or_404(db, domain_id).offensive_runs


@router.get("/offensive/runs/{run_id}", response_model=OffensiveRunOut)
def get_offensive_run(run_id: int, db: Session = Depends(get_db)) -> OffensiveRun:
    return get_run_or_404(db, run_id)


def request_stop(run: OffensiveRun, at: datetime) -> bool:
    """Stop `run`; True when it was active. A queued run ends now, a running one before its next step."""
    if not run.active:
        return False
    if run.kill_requested_at is None:
        run.kill_requested_at = at
    if run.status == OffensiveRunStatus.QUEUED:
        # Nothing was sent to the target yet; the worker will not claim a stopped run
        run.finish(OffensiveRunStatus.STOPPED, KILLED)
    return True


@router.post("/offensive/runs/{run_id}/stop", response_model=OffensiveRunOut)
def stop_offensive_run(run_id: int, db: Session = Depends(get_db)) -> OffensiveRun:
    """Stop one run. Stopping a run that already ended changes nothing."""
    run = get_run_or_404(db, run_id)
    if request_stop(run, datetime.now(UTC)):
        logger.warning("Offensive run %s stopped by the operator", run.id)
    db.commit()
    db.refresh(run)
    return run


@router.post("/offensive/kill", response_model=KillSwitchOut)
def kill_switch(db: Session = Depends(get_db)) -> KillSwitchOut:
    """The global kill switch (docs 12.7): stop every active offensive run, on every domain."""
    at = datetime.now(UTC)
    active = db.scalars(
        select(OffensiveRun).where(
            OffensiveRun.status.in_([OffensiveRunStatus.QUEUED, OffensiveRunStatus.RUNNING])
        )
    ).all()
    stopped = sum(request_stop(run, at) for run in active)
    db.commit()
    logger.warning("Kill switch: %s offensive run(s) stopped", stopped)
    return KillSwitchOut(stopped=stopped)
