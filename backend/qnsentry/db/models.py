from dataclasses import replace
from datetime import UTC, datetime
from enum import StrEnum

from sqlalchemy import DateTime, Enum, ForeignKey, String, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from qnsentry.risk import METHOD, Risk, compute_risk


class Base(DeclarativeBase):
    pass


# Allowed values, as defined in docs/project/10-data-contract.md
class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class ModuleStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class OffensiveRunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"  # every step ran
    STOPPED = "stopped"  # the kill switch, the gate or an unreachable target ended it early
    FAILED = "failed"  # the run itself broke (not a step: a failed step is a normal result)


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def enum_column(enum_class: type[StrEnum]) -> Enum:
    """Store the enum's value ("queued"), not its name ("QUEUED")."""
    return Enum(
        enum_class,
        native_enum=False,
        create_constraint=True,
        values_callable=lambda members: [member.value for member in members],
    )


class Client(Base):
    __tablename__ = "clients"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    domains: Mapped[list["Domain"]] = relationship(
        back_populates="client", cascade="all, delete-orphan", order_by="Domain.name"
    )

    @property
    def risk(self) -> Risk | None:
        """The client's risk: that of its riskiest domain, from each domain's latest scored scan."""
        latest = [domain.latest_risk for domain in self.domains]
        scored = [risk for risk in latest if risk is not None]
        if not scored:
            return None
        riskiest = max(scored, key=lambda risk: risk.score)
        # Incomplete when any domain's scan is: a finding missed on another domain could have
        # raised the client's score (the maximum), whichever domain is the riskiest now
        return replace(riskiest, complete=all(risk.complete for risk in scored))

    @property
    def risk_score(self) -> int | None:
        return self.risk.score if self.risk else None

    @property
    def risk_level(self) -> str | None:
        return self.risk.level if self.risk else None

    @property
    def risk_complete(self) -> bool | None:
        return self.risk.complete if self.risk else None

    @property
    def last_scan(self) -> "Scan | None":
        """The newest scan of any of its domains, also one that is running or failed (#16)."""
        scans = [scan for domain in self.domains for scan in domain.scans]
        return max(scans, key=lambda scan: scan.id, default=None)


class Domain(Base):
    __tablename__ = "domains"

    id: Mapped[int] = mapped_column(primary_key=True)
    client_id: Mapped[int] = mapped_column(
        ForeignKey("clients.id", ondelete="CASCADE")
    )
    # A domain belongs to one client only
    name: Mapped[str] = mapped_column(String(253), unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    # Permission to scan (#3): when the user confirmed they own the domain or have written
    # permission to scan it. Ownership (#48): when the DNS TXT record was found.
    permission_confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # A lab target we own and are authorized to actively attack (#100). Set by hand, never on
    # a production client: the offensive modules refuse to run against a domain without this
    # flag, so by construction they cannot be pointed at a real company (docs 12.2, 12.8).
    lab_target: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    # Where the lab's attackable web app answers (#101), e.g. http://dev.badsecurityinc.be:8080.
    # Set by hand together with lab_target and cleared when lab_target is cleared, so an
    # offensive run never takes an address from the operator at start time.
    lab_url: Mapped[str | None] = mapped_column(Text)

    client: Mapped[Client] = relationship(back_populates="domains")
    # Newest scan first, as the dashboard expects
    scans: Mapped[list["Scan"]] = relationship(
        back_populates="domain", cascade="all, delete-orphan", order_by="Scan.id.desc()"
    )
    # Addresses the user confirmed may get a port scan (#81)
    port_scan_approvals: Mapped[list["PortScanApproval"]] = relationship(
        back_populates="domain", cascade="all, delete-orphan", order_by="PortScanApproval.ip"
    )
    offensive_runs: Mapped[list["OffensiveRun"]] = relationship(
        back_populates="domain", cascade="all, delete-orphan", order_by="OffensiveRun.id.desc()"
    )

    @property
    def port_scan_ips(self) -> list[str]:
        return [approval.ip for approval in self.port_scan_approvals]

    @property
    def permission_confirmed(self) -> bool:
        return self.permission_confirmed_at is not None

    @property
    def verified(self) -> bool:
        return self.verified_at is not None

    @property
    def verification_record(self) -> str:
        """The TXT record the client adds to prove ownership (#48)."""
        # Imported here: Settings needs the configuration, which models alone do not
        from qnsentry.config import settings
        from qnsentry.verification import verification_record

        return verification_record(self.name, settings.domain_verification_secret)

    @property
    def latest_risk(self) -> Risk | None:
        """Risk of the newest scan that has a score (running and failed scans have none)."""
        return next((scan.risk for scan in self.scans if scan.risk is not None), None)


class PortScanApproval(Base):
    """An address of a domain that the user confirmed may get a port scan (#81).

    The TXT record of #48 proves control of the domain, not of the servers behind it: a
    host can point to shared hosting. So the user confirms each address explicitly.
    """

    __tablename__ = "port_scan_approvals"
    __table_args__ = (UniqueConstraint("domain_id", "ip"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"))
    ip: Mapped[str] = mapped_column(String(45))  # long enough for IPv6
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    domain: Mapped[Domain] = relationship(back_populates="port_scan_approvals")


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(
        ForeignKey("domains.id", ondelete="CASCADE")
    )
    status: Mapped[ScanStatus] = mapped_column(
        enum_column(ScanStatus), default=ScanStatus.QUEUED
    )
    context: Mapped[dict] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Risk score (#19), stored by the worker when the scan finishes (#59), so reading it never
    # loads the findings. All null while the scan runs and for a failed scan.
    risk_score: Mapped[int | None]
    risk_level: Mapped[str | None] = mapped_column(String(16))
    risk_complete: Mapped[bool | None]
    risk_points: Mapped[int | None]
    # qnsentry.risk.METHOD at the time: a later change of the weights shows on old scans
    risk_method: Mapped[int | None]

    domain: Mapped[Domain] = relationship(back_populates="scans")
    module_runs: Mapped[list["ModuleRun"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="ModuleRun.id"
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="Finding.id"
    )

    @property
    def risk(self) -> Risk | None:
        """The stored risk score (#59); None while the scan runs and for a failed scan."""
        if self.risk_score is None:
            return None
        return Risk(
            score=self.risk_score,
            level=self.risk_level,
            points=self.risk_points,
            complete=bool(self.risk_complete),
        )

    def store_risk(self) -> None:
        """Compute the risk score from the findings and store it on the scan (#59)."""
        risk = self.computed_risk()
        self.risk_score = risk.score if risk else None
        self.risk_level = risk.level if risk else None
        self.risk_complete = risk.complete if risk else None
        self.risk_points = risk.points if risk else None
        self.risk_method = METHOD if risk else None

    def computed_risk(self) -> Risk | None:
        """Risk score of the scan (#19), computed from its findings.

        Only for a finished scan: while it runs the findings are incomplete, and a failed
        scan has too few findings to mean anything (it would look safe).
        """
        if self.status not in (ScanStatus.COMPLETED, ScanStatus.PARTIAL):
            return None
        return compute_risk(
            (finding.severity for finding in self.findings),
            # A partial scan, one with warnings, or one with a module that is still a placeholder
            # keeps its score but is flagged: findings may be missing from those modules
            complete=self.status == ScanStatus.COMPLETED
            and not any(run.warnings for run in self.module_runs)
            and not any(finding.type == "placeholder" for finding in self.findings),
        )

    def mark_failed(self, reason: str) -> None:
        """End the scan as failed; modules that had not finished get `reason` as error."""
        finished_at = datetime.now(UTC)
        self.status = ScanStatus.FAILED
        self.finished_at = finished_at
        for module_run in self.module_runs:
            if module_run.status in (ModuleStatus.PENDING, ModuleStatus.RUNNING):
                module_run.status = ModuleStatus.FAILED
                module_run.error = reason
                module_run.finished_at = finished_at


class ModuleRun(Base):
    __tablename__ = "module_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    module: Mapped[str] = mapped_column(String(50))
    status: Mapped[ModuleStatus] = mapped_column(
        enum_column(ModuleStatus), default=ModuleStatus.PENDING
    )
    finding_count: Mapped[int] = mapped_column(default=0)
    error: Mapped[str | None] = mapped_column(Text)
    # Parts of the module that failed while it still had results (contract 10.3.1)
    warnings: Mapped[list[str]] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    scan: Mapped[Scan] = relationship(back_populates="module_runs")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    module: Mapped[str] = mapped_column(String(50))
    type: Mapped[str] = mapped_column(String(50))
    title: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(enum_column(Severity))
    asset: Mapped[str] = mapped_column(Text)
    details: Mapped[dict] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    scan: Mapped[Scan] = relationship(back_populates="findings")


class OffensiveRun(Base):
    """One offensive run against a lab target (#101, docs 12.4 and 12.7).

    A separate job from a scan: started only by a human who confirmed "I am authorized to
    attack this target", and stoppable at any time with the kill switch.
    """

    __tablename__ = "offensive_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"))
    status: Mapped[OffensiveRunStatus] = mapped_column(
        enum_column(OffensiveRunStatus), default=OffensiveRunStatus.QUEUED
    )
    # The domain's lab_url when the run started: what this run attacked, even if it changes later
    target_url: Mapped[str] = mapped_column(Text)
    # When the operator confirmed the attack; a run cannot exist without it
    confirmed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # Set by the kill switch; the worker stops before its next step
    kill_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Why the run ended early (kill switch, gate refusal, unreachable target); null when completed
    stopped_reason: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    domain: Mapped[Domain] = relationship(back_populates="offensive_runs")
    steps: Mapped[list["OffensiveStep"]] = relationship(
        back_populates="run", cascade="all, delete-orphan", order_by="OffensiveStep.id"
    )

    @property
    def active(self) -> bool:
        return self.status in (OffensiveRunStatus.QUEUED, OffensiveRunStatus.RUNNING)

    def finish(self, status: OffensiveRunStatus, reason: str | None = None) -> None:
        self.status = status
        self.stopped_reason = reason or None
        self.finished_at = datetime.now(UTC)


class OffensiveStep(Base):
    """The result of one executed step of an offensive run (a StepResult, stored)."""

    __tablename__ = "offensive_steps"

    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("offensive_runs.id", ondelete="CASCADE"))
    step: Mapped[str] = mapped_column(String(200))
    technique: Mapped[str] = mapped_column(String(20))  # MITRE ATT&CK id, e.g. T1190
    success: Mapped[bool]
    evidence: Mapped[str] = mapped_column(Text)
    detail: Mapped[dict] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    run: Mapped[OffensiveRun] = relationship(back_populates="steps")
