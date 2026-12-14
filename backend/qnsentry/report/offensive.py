"""Build the offensive engagement report of an offensive run (#106, docs 12.5 and 12.10).

Where the scan report (pdf.py, #17) says "this is what an attacker could see from the outside",
this report says "this is what an attacker did against the lab, step by step". For each executed
step it shows the MITRE ATT&CK technique, the evidence the step produced, and the remediation (the
blue-team half, from attack.py). It also places the chain on the cyber kill chain for a
management reader.

Like build_report, build_offensive_report works on plain data (OffensiveReportData) and is tested
without a database; the API turns an OffensiveRun into that data. It reuses the fonts, colours and
base styles of the scan report so the two PDFs look like one product.
"""

import io
from dataclasses import dataclass, field
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from qnsentry.offensive import attack, defender
from qnsentry.report.how_it_works import how_it_works_section
from qnsentry.report.pdf import (
    INK,
    LINE,
    MONO,
    MUTED,
    RAISED,
    SANS,
    SANS_BOLD,
    SIGNAL,
    _register_fonts,
    _styles,
    _x,
)

# Teal for a step that reached its goal, muted grey for one that did not. Deliberately not the
# severity palette: a succeeded attack step is not "good", it is just what happened.
SUCCESS = (colors.HexColor("#0a7a72"), colors.HexColor("#e5f4f2"))
MISS = (MUTED, colors.HexColor("#eef1f4"))

# The defender view (#109): green when a default log catches the step, amber when it leaves only a
# trace that looks normal, red when it leaves nothing. Here colour does mean good or bad: for the
# lab owner, an attack that is logged is the good case.
VISIBILITY_COLORS = {
    defender.LOGGED: colors.HexColor("#2f7d32"),
    defender.PARTIAL: colors.HexColor("#a86400"),
    defender.NOT_LOGGED: colors.HexColor("#b3261e"),
}


@dataclass
class OffensiveStepRow:
    """One executed step, in run order (what an OffensiveStep stores)."""

    step: str
    technique: str  # the ATT&CK id; attack.technique() turns it into name/tactic/remediation
    success: bool
    evidence: str


@dataclass
class OffensiveReportData:
    client: str
    domain: str
    target_url: str
    run_id: int
    status: str  # completed, stopped, failed, ...
    started_by: str
    started_at: datetime | None
    finished_at: datetime | None
    generated_at: datetime
    steps: list[OffensiveStepRow] = field(default_factory=list)
    # Why the run ended early (kill switch, gate refusal, unreachable target); None when completed
    stopped_reason: str | None = None


def build_offensive_report(data: OffensiveReportData) -> bytes:
    _register_fonts()
    styles = _offensive_styles()
    story = []

    # ---------- Title ----------
    story += [
        Paragraph("QN-SENTRY", styles["brand"]),
        Paragraph("Offensive engagement report", styles["title"]),
        Paragraph(
            f"{_x(data.client)} &middot; <font name='{MONO}'>{_x(data.target_url)}</font> &middot; "
            f"run #{data.run_id} of {(data.started_at or data.generated_at):%d/%m/%Y}",
            styles["meta"],
        ),
        Spacer(1, 6 * mm),
    ]

    succeeded = [s for s in data.steps if s.success]

    # ---------- Authorization banner ----------
    story.append(
        Paragraph(
            "<b>Authorized engagement.</b> Every step below was run against a lab the team owns and "
            "controls, after the authorization gate confirmed the target. No real organisation was "
            "attacked. The rules of engagement and the legal basis are in the project's legal chapter.",
            styles["banner"],
        )
    )
    story.append(Spacer(1, 4 * mm))

    # ---------- Summary ----------
    story += [Paragraph("Summary", styles["h1"]), Paragraph(_summary_text(data, succeeded), styles["body"])]
    if data.status != "completed" and data.stopped_reason:
        story.append(Paragraph(f"<b>The run ended early:</b> {_x(data.stopped_reason)}", styles["body"]))
    story += [Spacer(1, 3 * mm), _outcome_table(data, succeeded, styles), Spacer(1, 6 * mm)]

    # ---------- Kill chain (management view) ----------
    story += [
        Paragraph("How far the attack reached", styles["h1"]),
        Paragraph(
            "The same steps placed on the cyber kill chain. A stage is reached when a step of that "
            "stage succeeded; the further the chain is followed, the deeper the compromise.",
            styles["intro"],
        ),
        _kill_chain_table(succeeded, styles),
        Spacer(1, 6 * mm),
    ]

    # ---------- The attack chain, step by step ----------
    story.append(Paragraph("The attack chain, step by step", styles["h1"]))
    if data.steps:
        story.append(
            Paragraph(
                "Each step in the order it ran, with its MITRE ATT&CK technique, the evidence it "
                "produced, what a defender would see of it, and how to stop it.",
                styles["intro"],
            )
        )
        for number, row in enumerate(data.steps, start=1):
            story.append(_step_block(number, row, styles))
    else:
        story.append(Paragraph("The run executed no steps.", styles["body"]))

    # ---------- Defender view (#109) ----------
    if data.steps:
        story += [
            Spacer(1, 6 * mm),
            Paragraph("What a defender would see", styles["h1"]),
            Paragraph(_coverage_text(data.steps), styles["intro"]),
            _defender_table(data.steps, styles),
        ]

    # ---------- Consolidated remediation ----------
    story += [Spacer(1, 6 * mm), Paragraph("Remediation summary", styles["h1"])]
    remediations = _remediations(data.steps)
    if remediations:
        story.append(
            Paragraph(
                "The fixes from the steps above, grouped by technique. Done, these close the chain "
                "that was demonstrated.",
                styles["intro"],
            )
        )
        story.append(_remediation_table(remediations, styles))
    else:
        story.append(Paragraph("No techniques to remediate: no step was executed.", styles["body"]))

    # ---------- Appendix: how this engagement works (report chapter 8) ----------
    story += how_it_works_section(styles)

    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"QN-Sentry offensive report {data.domain}",
        author="QN-Sentry",
        subject=f"Offensive engagement report for {data.client}",
    )

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont(SANS, 8)
        canvas.setFillColor(MUTED)
        canvas.drawString(
            18 * mm, 10 * mm,
            f"Confidential: {data.client} | authorized lab engagement | generated {data.generated_at:%d/%m/%Y %H:%M} UTC",
        )
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()


# ---------- Parts ----------


def _summary_text(data: OffensiveReportData, succeeded: list[OffensiveStepRow]) -> str:
    total = len(data.steps)
    if total == 0:
        return (
            f"The offensive run against {_x(data.client)}'s lab executed no steps. "
            "Nothing was attempted against the target."
        )
    reached = _deepest_stage(succeeded)
    deepest = f" The attack reached the <b>{_x(reached)}</b> stage of the kill chain." if reached else ""
    return (
        f"The offensive run executed <b>{total} step{'s' if total != 1 else ''}</b> against "
        f"{_x(data.client)}'s lab, of which <b>{len(succeeded)}</b> reached their goal.{deepest} "
        "Each step below names its ATT&CK technique and how to close it."
    )


def _outcome_table(data: OffensiveReportData, succeeded: list[OffensiveStepRow], styles) -> Table:
    status_label = {
        "completed": "Completed",
        "stopped": "Stopped early",
        "failed": "Run failed",
    }.get(data.status, data.status.replace("_", " ").title())
    cells = [
        _tile(str(len(data.steps)), "STEPS RUN", INK, styles),
        _tile(str(len(succeeded)), "SUCCEEDED", SIGNAL, styles),
        _tile(status_label, "OUTCOME", INK, styles),
        _tile(_x(data.started_by), "STARTED BY", MUTED, styles),
    ]
    table = Table([cells], colWidths=[43 * mm] * 4, rowHeights=[18 * mm])
    style = [("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("BOX", (0, 0), (-1, -1), 0.5, LINE)]
    for index in range(4):
        style.append(("BACKGROUND", (index, 0), (index, 0), RAISED))
        style.append(("LINEAFTER", (index, 0), (index, 0), 0.5, colors.white))
    table.setStyle(TableStyle(style))
    return table


def _tile(value: str, label: str, color, styles) -> Paragraph:
    return Paragraph(
        f"<font size='15' color='{color.hexval()}'><b>{value}</b></font><br/>"
        f"<font size='7.5' color='{MUTED.hexval()}'>{label}</font>",
        styles["tile"],
    )


def _kill_chain_table(succeeded: list[OffensiveStepRow], styles) -> Table:
    reached = _stages_reached(succeeded)
    rows = [["Kill chain stage", "Reached", "By"]]
    for stage in attack.KILL_CHAIN:
        hits = reached.get(stage, [])
        mark = "Yes" if hits else "–"
        by = ", ".join(f"{t.id} {t.name}" for t in hits) if hits else ""
        rows.append([Paragraph(_x(stage), styles["cell"]), mark, Paragraph(_x(by), styles["cell"])])
    table = Table(rows, colWidths=[48 * mm, 20 * mm, None], repeatRows=1)
    style = [
        ("FONT", (0, 0), (-1, 0), SANS_BOLD, 8),
        ("TEXTCOLOR", (0, 0), (-1, 0), MUTED),
        ("BACKGROUND", (0, 0), (-1, 0), RAISED),
        ("FONT", (0, 1), (-1, -1), SANS, 9),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    for row, stage in enumerate(attack.KILL_CHAIN, start=1):
        if reached.get(stage):
            style.append(("TEXTCOLOR", (1, row), (1, row), SIGNAL))
            style.append(("FONT", (1, row), (1, row), SANS_BOLD, 9))
    table.setStyle(TableStyle(style))
    return table


def _step_block(number: int, row: OffensiveStepRow, styles) -> KeepTogether:
    tech = attack.technique(row.technique)
    fg, bg = SUCCESS if row.success else MISS
    verdict = "SUCCEEDED" if row.success else "DID NOT SUCCEED"
    badge = Table(
        [[Paragraph(f"<font color='{fg.hexval()}'><b>{verdict}</b></font>", styles["badge"])]],
        colWidths=[34 * mm],
        style=TableStyle(
            [("BACKGROUND", (0, 0), (-1, -1), bg), ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]
        ),
    )
    heading = Table(
        [[badge, Paragraph(f"<b>{number}. {_x(row.step)}</b>", styles["finding_title"])]],
        colWidths=[37 * mm, None],
        style=TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0)]),
    )
    return KeepTogether(
        [
            Spacer(1, 3 * mm),
            heading,
            Paragraph(
                f"<font name='{MONO}'>{_x(tech.id)}</font> {_x(tech.name)} &middot; "
                f"ATT&CK tactic: {_x(tech.tactic)} &middot; kill chain: {_x(tech.kill_chain)}",
                styles["step_tech"],
            ),
            Paragraph(f"<b>Evidence:</b> {_x(row.evidence)}", styles["step_text"]),
            *_defender_lines(row, styles),
            Paragraph(f"<b>Remediation:</b> {_x(tech.remediation)}", styles["step_text"]),
        ]
    )


def _defender_lines(row: OffensiveStepRow, styles) -> list[Paragraph]:
    seen = defender.view(row.step, row.technique)
    color = VISIBILITY_COLORS[seen.visibility]
    lines = [
        Paragraph(
            f"<b>Defender view:</b> <font color='{color.hexval()}'><b>"
            f"{_x(defender.VISIBILITY_LABELS[seen.visibility])}</b></font> in {_x(seen.log_source)}",
            styles["step_text"],
        )
    ]
    if seen.example:
        lines.append(Paragraph(_x(seen.example), styles["log_line"]))
    lines.append(Paragraph(f"<b>Detection:</b> {_x(seen.detection)}", styles["step_text"]))
    return lines


def _coverage_text(steps: list[OffensiveStepRow]) -> str:
    counts = defender.coverage([(row.step, row.technique) for row in steps])
    total = len(steps)
    return (
        f"With the lab's default logging, <b>{counts[defender.LOGGED]} of {total}</b> steps leave a "
        f"trace a simple rule alerts on, <b>{counts[defender.PARTIAL]}</b> leave a trace that looks "
        f"like normal use, and <b>{counts[defender.NOT_LOGGED]}</b> leave none. The detection rules in "
        "the step blocks above close those gaps."
    )


def _defender_table(steps: list[OffensiveStepRow], styles) -> Table:
    rows = [["Step", "Visibility", "Where it shows up"]]
    style = [
        ("FONT", (0, 0), (-1, 0), SANS_BOLD, 8),
        ("TEXTCOLOR", (0, 0), (-1, 0), MUTED),
        ("BACKGROUND", (0, 0), (-1, 0), RAISED),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    for number, row in enumerate(steps, start=1):
        seen = defender.view(row.step, row.technique)
        color = VISIBILITY_COLORS[seen.visibility]
        rows.append(
            [
                Paragraph(f"{number}. {_x(row.step)}", styles["cell"]),
                Paragraph(
                    f"<font color='{color.hexval()}'><b>{_x(defender.VISIBILITY_LABELS[seen.visibility])}</b></font>",
                    styles["cell"],
                ),
                Paragraph(_x(seen.log_source), styles["cell"]),
            ]
        )
    table = Table(rows, colWidths=[62 * mm, 28 * mm, None], repeatRows=1)
    table.setStyle(TableStyle(style))
    return table


def _remediation_table(remediations: list[tuple[attack.Technique, int]], styles) -> Table:
    rows = [["Technique", "Remediation"]]
    for tech, count in remediations:
        label = (
            f"<font name='{MONO}'>{_x(tech.id)}</font> {_x(tech.name)}"
            f"<br/><font size='7.5' color='{MUTED.hexval()}'>{count} step{'s' if count != 1 else ''}</font>"
        )
        rows.append([Paragraph(label, styles["cell"]), Paragraph(_x(tech.remediation), styles["cell"])])
    table = Table(rows, colWidths=[52 * mm, None], repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("FONT", (0, 0), (-1, 0), SANS_BOLD, 8),
                ("TEXTCOLOR", (0, 0), (-1, 0), MUTED),
                ("BACKGROUND", (0, 0), (-1, 0), RAISED),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return table


# ---------- Helpers ----------


def _stages_reached(succeeded: list[OffensiveStepRow]) -> dict[str, list[attack.Technique]]:
    """Per kill-chain stage, the distinct techniques of the succeeded steps that reached it."""
    stages: dict[str, list[attack.Technique]] = {}
    for stage in attack.KILL_CHAIN:
        seen: dict[str, attack.Technique] = {}
        for row in succeeded:
            tech = attack.technique(row.technique)
            if tech.kill_chain == stage and tech.id not in seen:
                seen[tech.id] = tech
        if seen:
            stages[stage] = list(seen.values())
    return stages


def _deepest_stage(succeeded: list[OffensiveStepRow]) -> str | None:
    """The last kill-chain stage any succeeded step reached, in chain order."""
    reached = _stages_reached(succeeded)
    for stage in reversed(attack.KILL_CHAIN):
        if stage in reached:
            return stage
    return None


def _remediations(steps: list[OffensiveStepRow]) -> list[tuple[attack.Technique, int]]:
    """Distinct techniques across all steps (succeeded or not), in first-seen order, with a count.

    Failed steps keep their remediation: the lecturer wants the defence for every technique that
    was attempted, not only the ones that worked.
    """
    order: list[str] = []
    counts: dict[str, int] = {}
    for row in steps:
        if row.technique not in counts:
            order.append(row.technique)
        counts[row.technique] = counts.get(row.technique, 0) + 1
    return [(attack.technique(tid), counts[tid]) for tid in order]


def _offensive_styles() -> dict[str, ParagraphStyle]:
    styles = _styles()
    base = dict(fontName=SANS, textColor=INK)
    styles["banner"] = ParagraphStyle(
        "banner", **base, fontSize=9, leading=13, borderPadding=6, borderWidth=0.5,
        borderColor=SIGNAL, backColor=colors.HexColor("#e5f4f2"),
    )
    styles["tile"] = ParagraphStyle("tile", fontName=SANS, alignment=1, leading=15)
    styles["h2"] = ParagraphStyle(
        "h2", **{**base, "fontName": SANS_BOLD}, fontSize=11, leading=15, spaceBefore=6, spaceAfter=2, keepWithNext=1
    )
    styles["step_tech"] = ParagraphStyle(
        "step_tech", **{**base, "textColor": MUTED}, fontSize=8.5, leading=12, leftIndent=37 * mm, spaceBefore=2
    )
    styles["step_text"] = ParagraphStyle(
        "step_text", **base, fontSize=9.5, leading=13, leftIndent=37 * mm, spaceBefore=2
    )
    styles["log_line"] = ParagraphStyle(
        "log_line", fontName=MONO, textColor=INK, fontSize=7.5, leading=10, leftIndent=37 * mm,
        spaceBefore=2, borderPadding=3, backColor=RAISED,
    )
    return styles
