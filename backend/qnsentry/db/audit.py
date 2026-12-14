"""Writing the offensive audit log (#107, docs 12.9).

One helper for the API and the worker, so every entry is filled the same way. It only adds the
entry to the session: the caller commits it together with the change it describes, so an
action and its audit entry are stored together or not at all. A refusal that ends in an HTTP
error is committed before the error is raised (see api/routers/offensive.py).
"""

from sqlalchemy.orm import Session

from qnsentry.db.models import AuditAction, Domain, OffensiveAuditEntry, OffensiveRun

# The operator of what the worker does: the step itself is executed by the worker, on the
# approval of the operator named in the detail
WORKER = "worker"


def record(
    db: Session,
    action: AuditAction,
    *,
    operator: str,
    result: str,
    domain: Domain | None = None,
    run: OffensiveRun | None = None,
    technique: str | None = None,
    detail: str = "",
) -> OffensiveAuditEntry:
    if domain is None and run is not None:
        domain = run.domain
    entry = OffensiveAuditEntry(
        action=action,
        operator=operator,
        domain_id=domain.id if domain is not None else None,
        domain_name=domain.name if domain is not None else None,
        run_id=run.id if run is not None else None,
        target=run.target_url if run is not None else (domain.lab_url if domain is not None else None),
        technique=technique,
        result=result,
        detail=detail,
    )
    db.add(entry)
    return entry
