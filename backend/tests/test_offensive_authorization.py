"""The offensive authorization gate (#100). A pure decision, so no database or DNS is needed.

Every offensive step calls authorize_offensive() first; it may only authorize an attack when
the domain is a lab target we own, with permission, verified, the record present now, and a
human confirmation for this run. Any one of those missing must refuse, with the matching
reason, so the operator (and the audit log) learns why.
"""

from datetime import UTC, datetime

import pytest

from qnsentry.db.models import Domain
from qnsentry.offensive.authorization import (
    NO_PERMISSION,
    NOT_CONFIRMED,
    NOT_LAB_TARGET,
    NOT_VERIFIED,
    OWNERSHIP_WITHDRAWN,
    Authorization,
    authorize_offensive,
)


def lab_domain(*, lab_target=True, permission=True, verified=True) -> Domain:
    """A domain with the flags set, built in memory (the gate only reads these)."""
    now = datetime.now(UTC)
    return Domain(
        name="lab.badsecurityinc.be",
        lab_target=lab_target,
        permission_confirmed_at=now if permission else None,
        verified_at=now if verified else None,
    )


def test_a_fully_cleared_lab_target_is_authorized():
    decision = authorize_offensive(lab_domain(), record_present=True, operator_confirmed=True)

    assert decision.authorized is True
    assert decision.reason == ""


def test_a_domain_that_is_not_a_lab_target_is_refused():
    decision = authorize_offensive(
        lab_domain(lab_target=False), record_present=True, operator_confirmed=True
    )

    assert decision.authorized is False
    assert decision.reason == NOT_LAB_TARGET


def test_without_permission_it_is_refused():
    decision = authorize_offensive(
        lab_domain(permission=False), record_present=True, operator_confirmed=True
    )

    assert decision == Authorization.refuse(NO_PERMISSION)


def test_an_unverified_target_is_refused():
    decision = authorize_offensive(
        lab_domain(verified=False), record_present=True, operator_confirmed=True
    )

    assert decision == Authorization.refuse(NOT_VERIFIED)


def test_a_withdrawn_record_is_refused_even_when_once_verified():
    # verified_at is still set, but the record is gone now: a run in progress must stop
    decision = authorize_offensive(lab_domain(), record_present=False, operator_confirmed=True)

    assert decision == Authorization.refuse(OWNERSHIP_WITHDRAWN)


def test_without_a_human_confirmation_it_is_refused():
    decision = authorize_offensive(lab_domain(), record_present=True, operator_confirmed=False)

    assert decision == Authorization.refuse(NOT_CONFIRMED)


def test_the_gate_never_raises_so_it_is_safe_to_call_before_every_step():
    # Nothing set at all: still a clean refusal, not an exception
    bare = Domain(name="x.example", lab_target=False)
    decision = authorize_offensive(bare, record_present=False, operator_confirmed=False)

    assert decision.authorized is False
    assert decision.reason  # some reason, never empty on a refusal


def test_allow_and_refuse_helpers():
    assert Authorization.allow() == Authorization(authorized=True, reason="")
    assert Authorization.refuse("no") == Authorization(authorized=False, reason="no")


@pytest.mark.parametrize(
    "reason", [NOT_LAB_TARGET, NO_PERMISSION, NOT_VERIFIED, OWNERSHIP_WITHDRAWN, NOT_CONFIRMED]
)
def test_every_reason_is_a_non_empty_message(reason):
    assert isinstance(reason, str) and reason.strip()
