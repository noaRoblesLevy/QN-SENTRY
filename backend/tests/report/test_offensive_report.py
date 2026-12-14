"""Tests for the offensive engagement report (#106): text read back from the generated PDF."""

import io
from datetime import UTC, datetime
from pathlib import Path

from pypdf import PdfReader

from qnsentry.offensive import attack
from qnsentry.report import how_it_works
from qnsentry.report.offensive import OffensiveReportData, OffensiveStepRow, build_offensive_report

FULL_CHAIN = [
    OffensiveStepRow("SQL injection login bypass", "T1190", True, "logged in as admin without a valid password"),
    OffensiveStepRow("SQL injection data exfiltration", "T1190", True, "recovered QN-SENTRY{sql_injection_on_the_dev_portal}"),
    OffensiveStepRow("Weak password guessing", "T1110", True, "the admin password is admin123"),
    OffensiveStepRow("Internal service discovery via the dev portal", "T1046", True, "internal-host:5000 answered"),
    OffensiveStepRow("Loot collection on the internal host via the portal", "T1090", True, "recovered QN-SENTRY{pivoted_to_the_internal_host}"),
]


def run(steps, *, status="completed", stopped_reason=None) -> OffensiveReportData:
    return OffensiveReportData(
        client="BadSecurityInc",
        domain="badsecurityinc.be",
        target_url="http://dev.badsecurityinc.be",
        run_id=3,
        status=status,
        started_by="noa",
        started_at=datetime(2026, 12, 14, 9, 0, tzinfo=UTC),
        finished_at=datetime(2026, 12, 14, 9, 5, tzinfo=UTC),
        generated_at=datetime(2026, 12, 14, 9, 6, tzinfo=UTC),
        steps=steps,
        stopped_reason=stopped_reason,
    )


def text_of(pdf: bytes) -> str:
    reader = PdfReader(io.BytesIO(pdf))
    return " ".join(" ".join(page.extract_text() for page in reader.pages).split())


def test_report_is_a_pdf_with_header_and_summary():
    pdf = build_offensive_report(run(FULL_CHAIN))

    assert pdf.startswith(b"%PDF")
    text = text_of(pdf)
    assert "Offensive engagement report" in text
    assert "BadSecurityInc" in text and "dev.badsecurityinc.be" in text
    assert "run #3 of 14/12/2026" in text
    assert "executed 5 steps" in text and "5" in text
    # The authorization banner must be on the report
    assert "Authorized engagement" in text


def test_every_step_shows_its_technique_and_remediation():
    text = text_of(build_offensive_report(run(FULL_CHAIN)))

    # Each step by name, in order, with its ATT&CK id and technique name
    assert "1. SQL injection login bypass" in text
    assert "T1190" in text and "Exploit Public-Facing Application" in text
    assert "T1110" in text and "Brute Force" in text
    assert "T1046" in text and "Network Service Discovery" in text
    assert "T1090" in text
    # The blue-team half: remediation text from attack.py
    assert "parameterised queries" in text
    assert "multi-factor authentication" in text


def test_kill_chain_view_marks_the_stages_reached():
    text = text_of(build_offensive_report(run(FULL_CHAIN)))

    assert "How far the attack reached" in text
    # The chain touches Exploitation (SQLi/brute force), Command and Control (the T1090 proxy)
    # and Actions on Objectives (the internal discovery), so all three stages appear.
    assert "Command and Control" in text
    assert "Exploitation" in text
    assert "Actions on Objectives" in text
    # The summary names the deepest stage reached, the last one in chain order
    assert "reached the Actions on Objectives stage" in text


def test_a_failed_step_still_appears_with_its_remediation():
    steps = [
        OffensiveStepRow("SQL injection login bypass", "T1190", True, "logged in as admin"),
        OffensiveStepRow("Weak password guessing", "T1110", False, "no password in the list worked"),
    ]
    text = text_of(build_offensive_report(run(steps)))

    assert "DID NOT SUCCEED" in text
    assert "Weak password guessing" in text
    # Remediation is given for an attempted technique even when the step failed
    assert "Brute Force" in text
    assert "executed 2 steps" in text and "1" in text  # 1 succeeded


def test_a_stopped_run_states_why_it_ended_early():
    text = text_of(
        build_offensive_report(
            run(FULL_CHAIN[:2], status="stopped", stopped_reason="The run was stopped with the kill switch.")
        )
    )

    assert "Stopped early" in text
    assert "ended early" in text
    assert "kill switch" in text


def test_a_run_with_no_steps_does_not_crash():
    text = text_of(build_offensive_report(run([])))

    assert "executed no steps" in text
    assert "No techniques to remediate" in text


def test_an_unknown_technique_id_is_shown_not_dropped():
    text = text_of(build_offensive_report(run([OffensiveStepRow("Mystery step", "T9999", True, "something happened")])))

    assert "Mystery step" in text
    assert "T9999" in text
    assert "not in the knowledge base yet" in text


def test_every_step_shows_what_a_defender_would_see():
    text = text_of(build_offensive_report(run(FULL_CHAIN)))

    assert "What a defender would see" in text
    assert "Defender view:" in text and "Detection:" in text
    # The example log lines are in the report
    assert "203.0.113.7" in text
    assert "POST /login" in text
    # The login bypass hides in a POST body, the UNION does not
    assert "Partly visible" in text and "Logged" in text


def test_defender_coverage_summary_counts_the_steps():
    text = text_of(build_offensive_report(run(FULL_CHAIN)))

    # Full chain: UNION and discovery logged; bypass, guessing and internal loot only partly
    assert "2 of 5 steps leave a trace a simple rule alerts on" in text
    assert "3 leave a trace that looks like normal use" in text
    assert "0 leave none" in text


def test_a_run_with_no_steps_has_no_defender_section():
    text = text_of(build_offensive_report(run([])))

    assert "What a defender would see" not in text


# ---------- attack.py knowledge base ----------


def test_known_technique_has_name_tactic_kill_chain_and_remediation():
    tech = attack.technique("T1190")
    assert tech.name == "Exploit Public-Facing Application"
    assert tech.tactic == "Initial Access"
    assert tech.kill_chain in attack.KILL_CHAIN
    assert tech.remediation


def test_unknown_technique_returns_a_safe_fallback():
    tech = attack.technique("T0000")
    assert tech.id == "T0000"
    assert tech.kill_chain in attack.KILL_CHAIN
    assert tech.remediation


def test_every_known_technique_maps_to_a_real_kill_chain_stage():
    for tech in attack.TECHNIQUES.values():
        assert tech.id in attack.TECHNIQUES
        assert tech.kill_chain in attack.KILL_CHAIN
        assert tech.name and tech.tactic and tech.remediation


def images_in(pdf: bytes) -> int:
    reader = PdfReader(io.BytesIO(pdf))
    return sum(len(page.images) for page in reader.pages)


def test_appendix_explains_how_the_engagement_works_with_the_four_drawings():
    pdf = build_offensive_report(run(FULL_CHAIN))
    text = text_of(pdf)

    assert "Appendix: how this engagement works" in text
    for title in ("The architecture", "The flow of one run", "The states of a run", "How the AI planner chooses a step"):
        assert title in text
    assert "qwen2.5:7b" in text and "rule planner" in text
    assert "Five safety layers" in text
    # The four drawings are embedded as images, not only mentioned
    assert images_in(pdf) == 4


def test_a_run_with_no_steps_still_explains_how_it_works():
    pdf = build_offensive_report(run([]))

    assert "Appendix: how this engagement works" in text_of(pdf)
    assert images_in(pdf) == 4


def test_drawings_in_the_backend_match_the_report_exports():
    # The Docker images only get backend/, so the PDF drawings are a copy of docs/report/img
    repo = Path(__file__).resolve().parents[3]
    for name in (how_it_works.ARCHITECTURE, how_it_works.SEQUENCE, how_it_works.RUN_STATES, how_it_works.PLANNER):
        exported = repo / "docs" / "report" / "img" / name
        if exported.exists():
            assert how_it_works.diagram_path(name).read_bytes() == exported.read_bytes(), name
        assert how_it_works.diagram_path(name).exists(), name