"""Starting, approving, following and stopping offensive runs over the API (#101, #107), and
the append-only audit log they write."""

import pytest
from kombu.exceptions import OperationalError
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from qnsentry import verification
from qnsentry.db.session import engine
from qnsentry.offensive.authorization import NOT_CONFIRMED, NOT_LAB_TARGET, OWNERSHIP_WITHDRAWN
from qnsentry.offensive.chain import default_chain
from qnsentry.offensive.executor import KILLED

LAB_URL = "http://dev.lab.badsecurityinc.be:8080"
NOA = {"operator": "noa"}


@pytest.fixture
def queued_runs(monkeypatch):
    runs = []
    monkeypatch.setattr("qnsentry.api.routers.offensive.run_offensive.delay", lambda run_id: runs.append(run_id))
    return runs


def fake_dns(monkeypatch, records):
    monkeypatch.setattr(verification, "txt_records", lambda domain: records)


def lab_domain(api, monkeypatch, name="lab.badsecurityinc.be", lab_url=LAB_URL):
    client_id = api.post("/api/clients", json={"name": "BadSecurityInc"}).json()["id"]
    domain = api.post(f"/api/clients/{client_id}/domains", json={"name": name, "permission_confirmed": True}).json()
    fake_dns(monkeypatch, [domain["verification_record"]])
    api.post(f"/api/domains/{domain['id']}/verify")
    api.put(f"/api/domains/{domain['id']}/lab-target", json={**NOA, "lab_target": True, "lab_url": lab_url})
    return {**domain, "client_id": client_id}


def stored_domain(api, domain):
    client = api.get(f"/api/clients/{domain['client_id']}").json()
    return next(d for d in client["domains"] if d["id"] == domain["id"])


def start(api, domain_id, confirmed=True, operator="noa"):
    return api.post(f"/api/domains/{domain_id}/offensive/runs", json={"operator": operator, "confirmed": confirmed})


def approve(api, run_id, step, operator="quinten"):
    return api.post(f"/api/offensive/runs/{run_id}/approve", json={"operator": operator, "step": step})


def audit(api, **query):
    return [(e["action"], e["result"]) for e in api.get("/api/offensive/audit", params=query).json()]


# ---------- lab URL ----------


def test_the_lab_url_is_stored_with_the_lab_target(api, monkeypatch):
    domain = lab_domain(api, monkeypatch)

    assert stored_domain(api, domain)["lab_url"] == LAB_URL


def test_a_lab_url_outside_the_domain_is_refused_and_audited(api, monkeypatch):
    domain = lab_domain(api, monkeypatch, lab_url=None)

    response = api.put(
        f"/api/domains/{domain['id']}/lab-target",
        json={**NOA, "lab_target": True, "lab_url": "http://some-company.example"},
    )

    assert response.status_code == 422
    assert stored_domain(api, domain)["lab_url"] is None
    assert audit(api, domain_id=domain["id"])[0] == ("lab_target_set", "refused")


def test_unmarking_the_lab_target_forgets_the_lab_url(api, monkeypatch):
    domain = lab_domain(api, monkeypatch)

    api.put(f"/api/domains/{domain['id']}/lab-target", json={**NOA, "lab_target": False, "lab_url": LAB_URL})

    assert stored_domain(api, domain)["lab_url"] is None


# ---------- starting a run ----------


def test_a_started_run_waits_for_the_approval_of_its_first_step(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)

    response = start(api, domain["id"])

    assert response.status_code == 201
    run = response.json()
    assert run["status"] == "awaiting_approval"
    assert run["target_url"] == LAB_URL
    assert run["started_by"] == "noa"
    # the planner chose the first step only; the next is chosen after it ran (#103)
    first = default_chain()[0]
    assert run["plan"] == [
        {
            "name": first.name,
            "technique": first.technique,
            "justification": run["plan"][0]["justification"],
            "planner": "rules",
        }
    ]
    assert "kill-chain order" in run["plan"][0]["justification"]
    assert run["pending_step"] == {"index": 0, **run["plan"][0]}
    assert run["steps"] == []
    # nothing is queued, so nothing is sent to the target, until a human approves
    assert queued_runs == []


def test_a_run_needs_the_confirmation(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)

    response = start(api, domain["id"], confirmed=False)

    assert response.status_code == 403
    assert response.json()["detail"] == NOT_CONFIRMED
    assert api.get(f"/api/domains/{domain['id']}/offensive/runs").json() == []


def test_the_confirmation_and_operator_are_required_in_the_body(api, monkeypatch):
    domain = lab_domain(api, monkeypatch)
    url = f"/api/domains/{domain['id']}/offensive/runs"

    assert api.post(url, json=NOA).status_code == 422
    assert api.post(url, json={**NOA, "confirmed": "yes"}).status_code == 422
    assert api.post(url, json={"confirmed": True}).status_code == 422


def test_a_domain_that_is_not_a_lab_is_never_attacked(api, monkeypatch):
    domain = lab_domain(api, monkeypatch)
    api.put(f"/api/domains/{domain['id']}/lab-target", json={**NOA, "lab_target": False})

    response = start(api, domain["id"])

    assert response.status_code == 403
    assert response.json()["detail"] == NOT_LAB_TARGET
    # the attempt is in the audit log (docs 12.8: refused and written to the audit log)
    assert audit(api, domain_id=domain["id"])[0] == ("run_refused", "refused")


def test_a_pulled_record_refuses_the_run(api, monkeypatch):
    domain = lab_domain(api, monkeypatch)
    fake_dns(monkeypatch, [])

    response = start(api, domain["id"])

    assert response.status_code == 403
    assert response.json()["detail"] == OWNERSHIP_WITHDRAWN
    # the withdrawal is stored, although the start was refused
    assert stored_domain(api, domain)["verified"] is False


def test_a_lab_without_url_cannot_start_a_run(api, monkeypatch):
    domain = lab_domain(api, monkeypatch, lab_url=None)

    assert start(api, domain["id"]).status_code == 409
    assert audit(api, domain_id=domain["id"])[0] == ("run_refused", "refused")


def test_a_waiting_run_blocks_a_new_one_until_it_is_stopped(api, monkeypatch):
    domain = lab_domain(api, monkeypatch)
    first = start(api, domain["id"]).json()["id"]

    assert start(api, domain["id"]).status_code == 409
    api.post(f"/api/offensive/runs/{first}/stop", json=NOA)
    assert start(api, domain["id"]).status_code == 201


# ---------- approving steps (#107) ----------


def test_approving_the_pending_step_queues_it(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)
    run_id = start(api, domain["id"]).json()["id"]

    response = approve(api, run_id, step=0)

    assert response.status_code == 200
    run = response.json()
    assert run["status"] == "queued"
    assert run["approved_by"] == "quinten"
    assert run["pending_step"] is None
    assert queued_runs == [run_id]


def test_only_the_pending_step_can_be_approved(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)
    run_id = start(api, domain["id"]).json()["id"]

    assert approve(api, run_id, step=1).status_code == 409
    assert approve(api, run_id, step=0).status_code == 200
    # a second click on the same step finds the run queued, not waiting
    assert approve(api, run_id, step=0).status_code == 409
    assert queued_runs == [run_id]


def test_a_stopped_run_cannot_be_approved(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)
    run_id = start(api, domain["id"]).json()["id"]
    api.post(f"/api/offensive/runs/{run_id}/stop", json=NOA)

    assert approve(api, run_id, step=0).status_code == 409
    assert queued_runs == []


def test_an_approval_needs_an_operator_and_an_integer_step(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)
    run_id = start(api, domain["id"]).json()["id"]
    url = f"/api/offensive/runs/{run_id}/approve"

    assert api.post(url, json={"step": 0}).status_code == 422
    assert api.post(url, json={**NOA, "step": "0"}).status_code == 422
    assert queued_runs == []


def test_an_approval_that_cannot_be_queued_waits_again(api, monkeypatch):
    def unavailable(run_id):
        raise OperationalError("redis down")

    monkeypatch.setattr("qnsentry.api.routers.offensive.run_offensive.delay", unavailable)
    domain = lab_domain(api, monkeypatch)
    run_id = start(api, domain["id"]).json()["id"]

    assert approve(api, run_id, step=0).status_code == 503
    run = api.get(f"/api/offensive/runs/{run_id}").json()
    assert run["status"] == "awaiting_approval"
    assert run["pending_step"]["index"] == 0


# ---------- stopping ----------


def test_stopping_a_waiting_run_ends_it_at_once(api, monkeypatch):
    domain = lab_domain(api, monkeypatch)
    run_id = start(api, domain["id"]).json()["id"]

    run = api.post(f"/api/offensive/runs/{run_id}/stop", json=NOA).json()

    assert run["status"] == "stopped"
    assert run["stopped_reason"] == KILLED


def test_stopping_a_queued_run_ends_it_at_once(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)
    run_id = start(api, domain["id"]).json()["id"]
    approve(api, run_id, step=0)

    assert api.post(f"/api/offensive/runs/{run_id}/stop", json=NOA).json()["status"] == "stopped"


def test_the_kill_switch_stops_every_active_run(api, monkeypatch, queued_runs):
    # each run starts while its own domain's record is the one in the fake DNS
    first = start(api, lab_domain(api, monkeypatch)["id"]).json()["id"]
    second_domain = lab_domain(api, monkeypatch, name="lab2.badsecurityinc.be", lab_url="http://lab2.badsecurityinc.be")
    second = start(api, second_domain["id"]).json()["id"]
    approve(api, second, step=0)  # one waiting, one queued

    assert api.post("/api/offensive/kill", json=NOA).json() == {"stopped": 2}
    assert [api.get(f"/api/offensive/runs/{i}").json()["status"] for i in (first, second)] == ["stopped", "stopped"]
    # pressing it again finds nothing left to stop
    assert api.post("/api/offensive/kill", json=NOA).json() == {"stopped": 0}


def test_stop_and_kill_need_an_operator(api, monkeypatch):
    domain = lab_domain(api, monkeypatch)
    run_id = start(api, domain["id"]).json()["id"]

    assert api.post(f"/api/offensive/runs/{run_id}/stop").status_code == 422
    assert api.post("/api/offensive/kill", json={}).status_code == 422


def test_runs_are_listed_newest_first(api, monkeypatch):
    domain = lab_domain(api, monkeypatch)
    first = start(api, domain["id"]).json()["id"]
    api.post(f"/api/offensive/runs/{first}/stop", json=NOA)
    second = start(api, domain["id"]).json()["id"]

    runs = api.get(f"/api/domains/{domain['id']}/offensive/runs").json()

    assert [run["id"] for run in runs] == [second, first]


def test_an_unknown_run_is_404(api):
    assert api.get("/api/offensive/runs/999").status_code == 404
    assert api.post("/api/offensive/runs/999/stop", json=NOA).status_code == 404
    assert approve(api, 999, step=0).status_code == 404


# ---------- the audit log ----------


def test_a_run_leaves_a_complete_trail_in_the_audit_log(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)
    run_id = start(api, domain["id"]).json()["id"]
    approve(api, run_id, step=1)  # refused: not the pending step
    approve(api, run_id, step=0)
    api.post("/api/offensive/kill", json={"operator": "teacher"})

    entries = api.get("/api/offensive/audit", params={"run_id": run_id}).json()

    assert [(e["action"], e["result"], e["operator"]) for e in reversed(entries)] == [
        ("run_started", "allowed", "noa"),
        ("step_planned", "planned", "noa"),
        ("step_refused", "refused", "quinten"),
        ("step_approved", "allowed", "quinten"),
        ("run_stopped", "stopped", "teacher"),
    ]
    assert {e["target"] for e in entries} == {LAB_URL}
    assert entries[1]["technique"] == default_chain()[0].technique  # the approval
    assert entries[3]["detail"].startswith(f"rules: {default_chain()[0].name}. ")  # the planner's choice
    # and the kill switch itself, which belongs to no run
    assert audit(api)[0] == ("kill_switch", "stopped")


def test_the_audit_log_outlives_the_domain(api, monkeypatch):
    domain = lab_domain(api, monkeypatch)
    start(api, domain["id"])

    api.delete(f"/api/clients/{domain['client_id']}")

    assert ("run_started", "allowed") in audit(api, domain_id=domain["id"])


@pytest.mark.parametrize(
    "statement",
    ["UPDATE offensive_audit_log SET operator = 'someone else'", "DELETE FROM offensive_audit_log", "TRUNCATE offensive_audit_log"],
)
def test_the_database_keeps_the_audit_log_append_only(api, monkeypatch, statement):
    lab_domain(api, monkeypatch)  # writes an entry

    with pytest.raises(DBAPIError, match="append-only"), engine.begin() as connection:
        connection.execute(text(statement))

    assert len(audit(api)) == 1


def test_a_planner_that_chooses_no_first_step_refuses_the_start(api, monkeypatch):
    from qnsentry.offensive.planner import PlanDecision

    domain = lab_domain(api, monkeypatch)
    monkeypatch.setattr(
        "qnsentry.api.routers.offensive.plan_next_step",
        lambda domain, target_url, history: PlanDecision(None, "nothing to attack", "ollama:stub"),
    )

    response = start(api, domain["id"])

    assert response.status_code == 409
    assert "nothing to attack" in response.json()["detail"]
    assert api.get(f"/api/domains/{domain['id']}/offensive/runs").json() == []
    assert audit(api)[0] == ("run_refused", "refused")
