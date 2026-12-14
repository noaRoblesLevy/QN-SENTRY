"""The offensive phase's API surface: marking a lab target and the authorization gate (#100).

Setting a domain as a lab target (by hand) and asking the gate whether an offensive run is
authorized right now. The actual offensive run is a separate worker job (#101); this is the
preflight it, and every step inside it, calls first.
"""

import logging

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from qnsentry.api.routers.domains import get_domain_or_404, record_present
from qnsentry.api.schemas import AuthorizationOut, DomainOut, LabTargetIn, OffensiveAuthorizeIn
from qnsentry.db.models import Domain
from qnsentry.db.session import get_db
from qnsentry.offensive.authorization import authorize_offensive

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
    domain.lab_target = payload.lab_target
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
