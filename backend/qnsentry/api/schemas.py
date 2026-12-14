"""Request and response bodies of the API (docs/project/10-data-contract.md, 10.5)."""

import ipaddress
import re
from datetime import datetime
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StringConstraints, field_validator

from qnsentry.db.models import AuditAction, ModuleStatus, OffensiveRunStatus, ScanStatus, Severity

# One or more labels of letters, digits and hyphens, followed by a top-level domain
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


# ---------- Request bodies ----------


class ClientCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=200)


class ClientUpdate(ClientCreate):
    """A new name for a client (#16), with the same rules as when it was created."""


class DomainCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    name: str
    # The user confirms they own the domain or have written permission to scan it (#3)
    # validate_default: the check must also run when the field is left out
    # StrictBool: a confirmation with legal weight only counts as the JSON value true,
    # not as "yes" or 1
    permission_confirmed: StrictBool = Field(False, validate_default=True)

    @field_validator("permission_confirmed")
    @classmethod
    def require_permission(cls, value: bool) -> bool:
        if not value:
            raise ValueError("Confirm that you own this domain or have written permission to scan it.")
        return value

    @field_validator("name")
    @classmethod
    def normalise_domain(cls, value: str) -> str:
        domain = value.lower().rstrip(".")
        if not DOMAIN_PATTERN.match(domain):
            raise ValueError("Enter a valid domain name, e.g. example.be")
        return domain


# Who performs an offensive action, for the audit log (#107). There is no login yet, so the
# operator names themselves with every offensive action; a known limitation until auth exists.
Operator = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


class OperatorIn(BaseModel):
    """The body of an offensive action that needs nothing but who does it (stop, kill switch)."""

    operator: Operator


class LabTargetIn(BaseModel):
    """Mark a domain as a lab target we may actively attack, or unmark it (#100).

    StrictBool: only the JSON value true or false, never "yes" or 1. Setting it has legal
    weight, so it is a deliberate true/false, never a loose value.
    """

    operator: Operator
    lab_target: StrictBool
    # Where the lab's attackable web app answers (#101). Must belong to the domain (see
    # qnsentry.offensive.scope); cleared when lab_target is set to false.
    lab_url: str | None = Field(default=None, max_length=2000)


class OffensiveAuthorizeIn(BaseModel):
    """The human confirmation for an offensive run (#100).

    This asks the gate for a verdict, so a missing or false confirmation is not a 422 but a
    refusal the gate returns (reason NOT_CONFIRMED): the preflight can be asked "would this be
    authorized?" and answer honestly. The hard "you must confirm" enforcement belongs on the
    run action itself (#101). StrictBool: only the JSON value true or false.
    """

    operator: Operator
    # The operator ticks "I am authorized to attack this target" for this run
    confirmed: StrictBool = False


class PortScanApprovalsIn(BaseModel):
    """The addresses of a domain the user confirms may get a port scan (#81)."""

    ips: list[str]

    @field_validator("ips")
    @classmethod
    def valid_addresses(cls, value: list[str]) -> list[str]:
        normalised = []
        for ip in value:
            try:
                address = str(ipaddress.ip_address(ip.strip()))
            except ValueError:
                raise ValueError(f"{ip} is not a valid IP address.") from None
            if address not in normalised:
                normalised.append(address)
        return normalised


# ---------- Response bodies ----------


class ScanSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    status: ScanStatus
    created_at: datetime
    # Risk score (#19); null while the scan runs or when it failed
    risk_score: int | None = None
    risk_level: str | None = None
    # False when the score comes from a partial scan (a module failed)
    risk_complete: bool | None = None
    # Version of the scoring method (#59): a score from an older method was computed with
    # other weights
    risk_method: int | None = None


class DomainOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    # Permission (#3) and ownership (#48): a scan needs both
    permission_confirmed: bool
    verified: bool
    # The TXT record to add to the domain, e.g. "qn-sentry-verify=3f9a..."
    verification_record: str
    # Addresses the user confirmed may get a port scan (#81)
    port_scan_ips: list[str]
    # A lab target we own and may actively attack (#100); false for every production client
    lab_target: bool
    # Where an offensive run attacks the lab (#101); null unless lab_target
    lab_url: str | None = None


class OffensiveRunIn(BaseModel):
    """Start an offensive run (#101). Unlike the preflight, the confirmation is required here:
    no run exists without a human having ticked "I am authorized to attack this target"."""

    operator: Operator
    confirmed: StrictBool


class StepApprovalIn(BaseModel):
    """A human approves the next step of an offensive run (#107).

    `step` is the index of the step the operator saw. An approval of any other step (a stale
    screen, a double click) is refused, so a human never approves a step they did not see.
    """

    operator: Operator
    step: StrictInt


class PlannedStepOut(BaseModel):
    name: str
    technique: str  # MITRE ATT&CK id
    # Why the planner chose this step (#103), and which planner: "rules" or "ollama:<model>".
    # Empty for runs from before the planner.
    justification: str = ""
    planner: str = ""


class PendingStepOut(PlannedStepOut):
    # Its index in the plan: send it back with the approval
    index: int


class OffensiveStepOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    step: str
    technique: str  # MITRE ATT&CK id
    success: bool
    evidence: str
    detail: dict[str, Any]
    created_at: datetime


class OffensiveRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    domain_id: int
    status: OffensiveRunStatus
    target_url: str
    confirmed_at: datetime
    kill_requested_at: datetime | None
    # Why the run ended early; null when it completed or still runs
    stopped_reason: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    started_by: str
    # Who approved the step that runs now; null while the run waits or has ended
    approved_by: str | None
    # Every step the run will execute, in order, as shown to the operator
    plan: list[PlannedStepOut]
    # The step that waits for approval; null unless status is awaiting_approval
    pending_step: PendingStepOut | None
    steps: list[OffensiveStepOut]


class AuditEntryOut(BaseModel):
    """One entry of the offensive audit log (#107)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    action: AuditAction
    operator: str
    domain_id: int | None
    domain_name: str | None
    run_id: int | None
    target: str | None
    technique: str | None
    result: str
    detail: str


class KillSwitchOut(BaseModel):
    """The global kill switch's result: how many active runs were told to stop."""

    stopped: int


class AuthorizationOut(BaseModel):
    """The offensive authorization gate's verdict (#100)."""

    authorized: bool
    # Empty when authorized; the refusal message otherwise
    reason: str = ""


class AddressOut(BaseModel):
    """An address of a domain's hosts, and whether it may get a port scan (#81)."""

    ip: str
    # Host names that resolved to it in the latest scan; [] for an approved address the
    # latest scan did not see anymore
    hosts: list[str]
    approved: bool


class DomainWithScans(DomainOut):
    scans: list[ScanSummary]


class LastScan(BaseModel):
    """The newest scan of any of the client's domains, for the client overview (#16)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    domain_id: int
    status: ScanStatus
    created_at: datetime
    finished_at: datetime | None


class ClientOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    domains: list[DomainOut]
    # Risk of the riskiest domain (#19); null when no domain has a finished scan
    risk_score: int | None = None
    risk_level: str | None = None
    # False when the score comes from a partial scan (a module failed)
    risk_complete: bool | None = None
    # Null when none of its domains was scanned yet
    last_scan: LastScan | None = None


class ClientDetail(ClientOut):
    domains: list[DomainWithScans]


class ModuleRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    module: str
    status: ModuleStatus
    finding_count: int
    error: str | None
    # Parts that failed while the module still had results; [] when there are none
    warnings: list[str]


class ScanOut(BaseModel):
    id: int
    domain: str
    status: ScanStatus
    created_at: datetime
    modules: list[ModuleRunOut]
    # Risk score (#19); null while the scan runs or when it failed
    risk_score: int | None = None
    risk_level: str | None = None
    # False when the score comes from a partial scan (a module failed)
    risk_complete: bool | None = None
    risk_method: int | None = None


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    module: str
    type: str
    title: str
    description: str
    severity: Severity
    asset: str
    details: dict[str, Any]
    created_at: datetime
