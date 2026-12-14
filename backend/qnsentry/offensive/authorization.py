"""The authorization gate for active exploitation (issue #100, docs 12.2 and 12.8).

Active exploitation may run ONLY against a target we own and are authorized to attack. This
module is where that promise is turned into code: an offensive run, and every single step
inside it, must pass `authorize_offensive()` before anything is sent to the target.

The gate is a pure decision: it takes a domain and two facts the caller has already
established (is the ownership TXT record on the domain right now, and did a human just
confirm the attack), and returns whether the attack is authorized. It does no DNS lookup and
touches no database itself, for two reasons:

- it can be unit-tested without a network or a database, and
- it is cheap to call again before every step: the caller refreshes `record_present` (a new
  DNS lookup) and `operator_confirmed`, and asks the gate again. Re-checking every step is
  the point: a client that pulls the TXT record, or an operator who did not confirm, must
  stop the run mid-way, not only at the start (like `start_scan` already re-checks a scan).

Any refusal is returned with a clear reason so the caller can show it and write it to the
audit log (#107). The reasons are constants so tests and the UI can match on them.
"""

from dataclasses import dataclass

from qnsentry.db.models import Domain

# Refusal reasons. Each is a message safe to show the operator and to log.
NOT_LAB_TARGET = (
    "This domain is not marked as a lab target, so it may not be actively attacked. "
    "Active exploitation only runs against a lab we own and marked by hand."
)
NO_PERMISSION = "Confirm permission to scan this domain before attacking it."
NOT_VERIFIED = "Verify that you control this domain before attacking it."
OWNERSHIP_WITHDRAWN = (
    "The ownership TXT record is no longer on this domain, so authorization to attack it is "
    "withdrawn."
)
NOT_CONFIRMED = (
    "A human must confirm 'I am authorized to attack this target' before each offensive run."
)


@dataclass(frozen=True)
class Authorization:
    """The gate's verdict. `reason` is empty when authorized, a refusal message otherwise."""

    authorized: bool
    reason: str = ""

    @classmethod
    def allow(cls) -> "Authorization":
        return cls(authorized=True)

    @classmethod
    def refuse(cls, reason: str) -> "Authorization":
        return cls(authorized=False, reason=reason)


def authorize_offensive(
    domain: Domain, *, record_present: bool, operator_confirmed: bool
) -> Authorization:
    """Decide whether `domain` may be actively attacked right now.

    All of the following must hold, or the attack is refused with the matching reason above:

    - `domain.lab_target` is true (set by hand; a production client never has it) -> else NOT_LAB_TARGET
    - `domain.permission_confirmed` is true (#3)                                   -> else NO_PERMISSION
    - `domain.verified` is true (#48, the TXT record was found at some point)       -> else NOT_VERIFIED
    - `record_present` is true (the record is on the domain *now*, a fresh check)   -> else OWNERSHIP_WITHDRAWN
    - `operator_confirmed` is true (a human ticked the confirmation this run)       -> else NOT_CONFIRMED

    Return `Authorization.allow()` when every check passes, otherwise
    `Authorization.refuse(<reason>)`.

    This runs before every step, so it must stay a pure, total function: no exceptions, no
    side effects, just a verdict from its inputs.
    """
    # lab_target first, on purpose: the very first thing a non-lab domain is told is that it
    # may not be attacked at all, before any detail about permission or verification. That is
    # the "by construction" guarantee, and it leaks nothing about a real domain's state. After
    # that, the order follows fixability (permission -> verified -> the record now), so the
    # operator of an actual lab target is always pointed at the next step to take.
    if not domain.lab_target:
        return Authorization.refuse(NOT_LAB_TARGET)
    if not domain.permission_confirmed:
        return Authorization.refuse(NO_PERMISSION)
    if not domain.verified:
        return Authorization.refuse(NOT_VERIFIED)
    if not record_present:
        return Authorization.refuse(OWNERSHIP_WITHDRAWN)
    if not operator_confirmed:
        return Authorization.refuse(NOT_CONFIRMED)
    return Authorization.allow()
