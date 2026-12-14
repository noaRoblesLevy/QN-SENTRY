"""The offensive phase's API surface (#100, #101, #107).

Marking a lab target (by hand), the authorization preflight, and the offensive run itself:
starting one (only with a human confirmation and a passing gate), approving each step before
it runs, following it, stopping it, and the global kill switch that stops every run at once.

Every one of these actions is written to the append-only audit log, refusals included, with
the operator's name (#107). A refusal that ends in an HTTP error commits its audit entry
first, so the error never loses the record of the attempt.
"""

import logging
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from kombu.exceptions import OperationalError as QueueUnavailable
from sqlalchemy import select
from sqlalchemy.orm import Session

from qnsentry.api.routers.domains import get_domain_or_404, record_present
from qnsentry.api.schemas import (
    AuditEntryOut,
    AuthorizationOut,
    DomainOut,
    KillSwitchOut,
    LabTargetIn,
    OffensiveAuthorizeIn,
    OffensiveRunIn,
    OffensiveRunOut,
    OperatorIn,
    StepApprovalIn,
)
from qnsentry.db.audit import record
from qnsentry.db.models import (
    ACTIVE_RUN_STATUSES,
    AuditAction,
    Domain,
    OffensiveAuditEntry,
    OffensiveRun,
    OffensiveRunStatus,
)
from qnsentry.db.session import get_db
from qnsentry.offensive.authorization import Authorization, authorize_offensive
from qnsentry.offensive.executor import KILLED
from qnsentry.offensive.scope import lab_url_allowed
from qnsentry.report.offensive import OffensiveReportData, OffensiveStepRow, build_offensive_report
from qnsentry.worker.offensive import plan_next_step, record_plan, run_offensive

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["offensive"])


def refuse(db: Session, status_code: int, message: str) -> HTTPException:
    """Commit the audit entry of a refusal, then return the error to raise."""
    db.commit()
    return HTTPException(status_code, message)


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
        message = f"{payload.lab_url} is not part of the lab {domain.name}, so it may not be attacked."
        record(db, AuditAction.LAB_TARGET_SET, operator=payload.operator, domain=domain, result="refused", detail=message)
        raise refuse(db, status.HTTP_422_UNPROCESSABLE_CONTENT, message)
    domain.lab_target = payload.lab_target
    # Unmarking also forgets where the lab was: a domain that is no longer a lab keeps nothing
    # an offensive run could aim at
    domain.lab_url = payload.lab_url if payload.lab_target else None
    record(
        db,
        AuditAction.LAB_TARGET_SET,
        operator=payload.operator,
        domain=domain,
        result="marked" if payload.lab_target else "unmarked",
        detail=f"lab URL {domain.lab_url}" if domain.lab_url else "",
    )
    db.commit()
    db.refresh(domain)
    logger.info("Domain %s lab_target set to %s by %s", domain.name, payload.lab_target, payload.operator)
    return domain


def check_authorization(db: Session, domain: Domain, *, confirmed: bool) -> Authorization:
    """The gate's verdict for `domain` now, with a fresh ownership check (#100).

    The fresh check is done here, so the gate stays a pure decision. A client that pulled the
    TXT record has its verification withdrawn exactly as a scan would (#48). A failed DNS
    lookup raises the 503 of record_present.
    """
    # Only for a verified domain: an unverified domain is refused on "not verified" before the
    # record ever matters, and this avoids a pointless DNS lookup (and its 503).
    present = domain.verified and record_present(domain)

    # Ask the gate while the domain still reads as verified, so a pulled record surfaces as
    # OWNERSHIP_WITHDRAWN (the useful message), not the generic NOT_VERIFIED.
    verdict = authorize_offensive(domain, record_present=present, operator_confirmed=confirmed)

    # Then persist the withdrawal: a verified domain whose record is gone loses its
    # verification, exactly like start_scan does, so the dashboard shows Verify again.
    if domain.verified and not present:
        domain.verified_at = None
    if not verdict.authorized:
        logger.warning("Offensive action refused for %s: %s", domain.name, verdict.reason)
    return verdict


def audited_check(
    db: Session, domain: Domain, action: AuditAction, *, operator: str, confirmed: bool
) -> Authorization:
    """check_authorization, with a failed DNS lookup written to the audit log before its 503."""
    try:
        return check_authorization(db, domain, confirmed=confirmed)
    except HTTPException as error:
        record(db, action, operator=operator, domain=domain, result="refused", detail=error.detail)
        db.commit()
        raise


@router.post("/domains/{domain_id}/offensive/authorize", response_model=AuthorizationOut)
def authorize(
    domain_id: int, payload: OffensiveAuthorizeIn, db: Session = Depends(get_db)
) -> AuthorizationOut:
    """Ask the gate whether `domain_id` may be actively attacked right now (#100).

    Returns 200 with authorized=true/false; every answer is written to the audit log (#107).
    """
    domain = get_domain_or_404(db, domain_id)
    verdict = audited_check(
        db, domain, AuditAction.AUTHORIZATION_CHECKED, operator=payload.operator, confirmed=payload.confirmed
    )
    record(
        db,
        AuditAction.AUTHORIZATION_CHECKED,
        operator=payload.operator,
        domain=domain,
        result="allowed" if verdict.authorized else "refused",
        detail=verdict.reason,
    )
    db.commit()
    return AuthorizationOut(authorized=verdict.authorized, reason=verdict.reason)


# A run that was approved but whose worker died stays queued or running forever; after this
# long it no longer blocks a new run on the same domain. A run waiting for a human never times
# out: the operator stops it.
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

    The planner (#103) chooses the first step; the run is created with it and waits for its
    approval (#107): nothing is sent to the target yet. With an Ollama model configured this
    request waits for the model (at most OLLAMA_TIMEOUT_SECONDS, then the rule planner chooses). 403 with the gate's reason when the attack is not
    authorized right now, 409 when the lab has no URL or a run is already active.
    """
    domain = get_domain_or_404(db, domain_id)

    def refused(status_code: int, message: str) -> HTTPException:
        record(db, AuditAction.RUN_REFUSED, operator=payload.operator, domain=domain, result="refused", detail=message)
        return refuse(db, status_code, message)

    verdict = audited_check(
        db, domain, AuditAction.RUN_REFUSED, operator=payload.operator, confirmed=payload.confirmed
    )
    if not verdict.authorized:
        raise refused(status.HTTP_403_FORBIDDEN, verdict.reason)
    if not domain.lab_url:
        raise refused(status.HTTP_409_CONFLICT, "Set the lab URL of this lab target before starting a run.")
    # Checked again, not only when the URL was set: the rule may have become stricter since
    if not lab_url_allowed(domain.name, domain.lab_url):
        raise refused(
            status.HTTP_403_FORBIDDEN,
            f"{domain.lab_url} is not part of the lab {domain.name}, so it may not be attacked.",
        )

    started = datetime.now(UTC)
    for active in (run for run in domain.offensive_runs if run.active):
        if active.status == OffensiveRunStatus.AWAITING_APPROVAL or active.created_at >= started - RUN_TIMEOUT:
            raise refused(
                status.HTTP_409_CONFLICT, "An offensive run is already active for this domain. Stop it first."
            )
        active.finish(OffensiveRunStatus.FAILED, "The run did not finish in time.")

    # The planner (#103) chooses the first step now and every next one after the step before it
    decision = plan_next_step(domain, domain.lab_url, [])
    if decision.step is None:
        raise refused(status.HTTP_409_CONFLICT, f"The planner chose no first step: {decision.justification}")
    run = OffensiveRun(
        domain=domain, target_url=domain.lab_url, confirmed_at=started, started_by=payload.operator,
        plan=[decision.plan_entry()],
    )
    db.add(run)
    db.flush()  # the run's id, for the audit entries
    record(
        db, AuditAction.RUN_STARTED, operator=payload.operator, run=run, result="allowed",
        detail="the planner chooses each step; each waits for approval",
    )
    record_plan(db, decision, operator=payload.operator, run=run)
    db.commit()
    db.refresh(run)
    logger.warning("Offensive run %s started against %s by %s", run.id, run.target_url, payload.operator)
    return run


@router.post("/offensive/runs/{run_id}/approve", response_model=OffensiveRunOut)
def approve_step(run_id: int, payload: StepApprovalIn, db: Session = Depends(get_db)) -> OffensiveRun:
    """A human approves the run's next step, which is then queued for the worker (#107).

    409 when the run is not waiting for an approval, or when `step` is not the step it waits
    for. The worker still asks the gate and the kill switch before it executes the step.
    """
    run = get_run_or_404(db, run_id)

    def refused(message: str) -> HTTPException:
        record(db, AuditAction.STEP_REFUSED, operator=payload.operator, run=run, result="refused", detail=message)
        return refuse(db, status.HTTP_409_CONFLICT, message)

    if run.status == OffensiveRunStatus.AWAITING_APPROVAL and run.kill_requested_at is not None:
        # The kill switch was pressed while the last step ran: never approve past it
        run.finish(OffensiveRunStatus.STOPPED, KILLED)
        raise refused(KILLED)
    pending = run.pending_step
    if pending is None:
        raise refused(f"The run is {run.status.value}, not waiting for an approval.")
    if payload.step != pending["index"]:
        raise refused(f"Step {payload.step} is not the step that waits for approval (step {pending['index']}).")

    run.status = OffensiveRunStatus.QUEUED
    run.approved_by = payload.operator
    record(
        db, AuditAction.STEP_APPROVED, operator=payload.operator, run=run, technique=pending["technique"],
        result="allowed", detail=f"step {pending['index']}: {pending['name']}",
    )
    db.commit()
    logger.warning("Offensive run %s: step %s approved by %s", run.id, pending["index"], payload.operator)

    try:
        run_offensive.delay(run.id)
    except QueueUnavailable as error:
        logger.exception("Could not queue offensive run %s", run.id)
        # Nothing ran: the step waits for an approval again
        run.status = OffensiveRunStatus.AWAITING_APPROVAL
        run.approved_by = None
        record(
            db, AuditAction.STEP_REFUSED, operator=payload.operator, run=run, technique=pending["technique"],
            result="refused", detail="The approved step could not be queued.",
        )
        db.commit()
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "The step could not be queued. Approve it again later."
        ) from error
    db.refresh(run)
    return run


@router.get("/domains/{domain_id}/offensive/runs", response_model=list[OffensiveRunOut])
def list_offensive_runs(domain_id: int, db: Session = Depends(get_db)) -> list[OffensiveRun]:
    """The domain's offensive runs, newest first."""
    return get_domain_or_404(db, domain_id).offensive_runs


@router.get("/offensive/runs/{run_id}", response_model=OffensiveRunOut)
def get_offensive_run(run_id: int, db: Session = Depends(get_db)) -> OffensiveRun:
    return get_run_or_404(db, run_id)


def request_stop(db: Session, run: OffensiveRun, at: datetime, *, operator: str, detail: str) -> bool:
    """Stop `run`; True when it was active.

    A run waiting for approval or queued ends now (nothing is being sent to the target); a
    running one before its next step, and its current step is the last.
    """
    if not run.active:
        return False
    if run.kill_requested_at is None:
        run.kill_requested_at = at
    if run.status in (OffensiveRunStatus.AWAITING_APPROVAL, OffensiveRunStatus.QUEUED):
        # The worker will not claim a stopped run
        run.finish(OffensiveRunStatus.STOPPED, KILLED)
    record(db, AuditAction.RUN_STOPPED, operator=operator, run=run, result="stopped", detail=detail)
    return True


@router.post("/offensive/runs/{run_id}/stop", response_model=OffensiveRunOut)
def stop_offensive_run(run_id: int, payload: OperatorIn, db: Session = Depends(get_db)) -> OffensiveRun:
    """Stop one run. Stopping a run that already ended changes nothing."""
    run = get_run_or_404(db, run_id)
    if request_stop(db, run, datetime.now(UTC), operator=payload.operator, detail="stopped by the operator"):
        logger.warning("Offensive run %s stopped by %s", run.id, payload.operator)
    db.commit()
    db.refresh(run)
    return run


@router.post("/offensive/kill", response_model=KillSwitchOut)
def kill_switch(payload: OperatorIn, db: Session = Depends(get_db)) -> KillSwitchOut:
    """The global kill switch (docs 12.7): stop every active offensive run, on every domain."""
    at = datetime.now(UTC)
    active = db.scalars(select(OffensiveRun).where(OffensiveRun.status.in_(ACTIVE_RUN_STATUSES))).all()
    stopped = sum(request_stop(db, run, at, operator=payload.operator, detail="kill switch") for run in active)
    record(db, AuditAction.KILL_SWITCH, operator=payload.operator, result="stopped", detail=f"{stopped} run(s) stopped")
    db.commit()
    logger.warning("Kill switch by %s: %s offensive run(s) stopped", payload.operator, stopped)
    return KillSwitchOut(stopped=stopped)


@router.get("/offensive/audit", response_model=list[AuditEntryOut])
def audit_log(
    domain_id: int | None = None,
    run_id: int | None = None,
    limit: int = Query(default=200, ge=1, le=1000),
    db: Session = Depends(get_db),
) -> list[OffensiveAuditEntry]:
    """The offensive audit log, newest first, optionally for one domain or one run (#107)."""
    query = select(OffensiveAuditEntry).order_by(OffensiveAuditEntry.id.desc()).limit(limit)
    if domain_id is not None:
        query = query.where(OffensiveAuditEntry.domain_id == domain_id)
    if run_id is not None:
        query = query.where(OffensiveAuditEntry.run_id == run_id)
    return list(db.scalars(query))


@router.get(
    "/offensive/runs/{run_id}/report.pdf",
    response_class=Response,
    responses={200: {"content": {"application/pdf": {}}, "description": "The offensive report"}},
)
def get_offensive_report(run_id: int, db: Session = Depends(get_db)) -> Response:
    """PDF offensive engagement report of a run: the attack chain, the ATT&CK mapping and the
    per-step remediation (#106)."""
    run = get_run_or_404(db, run_id)
    if run.active:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "The report is available when the run has finished."
        )
    pdf = build_offensive_report(offensive_report_data(run))
    filename = f"qn-sentry-offensive-{run.domain.name}-run-{run.id}.pdf"
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def offensive_report_data(run: OffensiveRun) -> OffensiveReportData:
    return OffensiveReportData(
        client=run.domain.client.name,
        domain=run.domain.name,
        target_url=run.target_url,
        run_id=run.id,
        status=run.status.value,
        started_by=run.started_by,
        started_at=run.started_at,
        finished_at=run.finished_at,
        generated_at=datetime.now(UTC),
        steps=[
            OffensiveStepRow(step=s.step, technique=s.technique, success=s.success, evidence=s.evidence)
            for s in run.steps
        ],
        stopped_reason=run.stopped_reason,
    )
