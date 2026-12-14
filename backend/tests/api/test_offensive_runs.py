"""Starting, following and stopping offensive runs over the API (#101)."""

import pytest

from qnsentry import verification
from qnsentry.offensive.authorization import NOT_CONFIRMED, NOT_LAB_TARGET, OWNERSHIP_WITHDRAWN
from qnsentry.offensive.executor import KILLED

LAB_URL = "http://dev.lab.badsecurityinc.be:8080"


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
    api.put(f"/api/domains/{domain['id']}/lab-target", json={"lab_target": True, "lab_url": lab_url})
    return {**domain, "client_id": client_id}


def stored_domain(api, domain):
    client = api.get(f"/api/clients/{domain['client_id']}").json()
    return next(d for d in client["domains"] if d["id"] == domain["id"])


def start(api, domain_id, confirmed=True):
    return api.post(f"/api/domains/{domain_id}/offensive/runs", json={"confirmed": confirmed})


# ---------- lab URL ----------


def test_the_lab_url_is_stored_with_the_lab_target(api, monkeypatch):
    domain = lab_domain(api, monkeypatch)

    assert stored_domain(api, domain)["lab_url"] == LAB_URL


def test_a_lab_url_outside_the_domain_is_refused(api, monkeypatch):
    domain = lab_domain(api, monkeypatch, lab_url=None)

    response = api.put(
        f"/api/domains/{domain['id']}/lab-target", json={"lab_target": True, "lab_url": "http://some-company.example"}
    )

    assert response.status_code == 422
    assert stored_domain(api, domain)["lab_url"] is None


def test_unmarking_the_lab_target_forgets_the_lab_url(api, monkeypatch):
    domain = lab_domain(api, monkeypatch)

    api.put(f"/api/domains/{domain['id']}/lab-target", json={"lab_target": False, "lab_url": LAB_URL})

    assert stored_domain(api, domain)["lab_url"] is None


# ---------- starting a run ----------


def test_a_confirmed_run_on_an_authorized_lab_is_queued(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)

    response = start(api, domain["id"])

    assert response.status_code == 201
    run = response.json()
    assert run["status"] == "queued"
    assert run["target_url"] == LAB_URL
    assert run["steps"] == []
    assert queued_runs == [run["id"]]


def test_a_run_needs_the_confirmation(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)

    response = start(api, domain["id"], confirmed=False)

    assert response.status_code == 403
    assert response.json()["detail"] == NOT_CONFIRMED
    assert queued_runs == []


def test_the_confirmation_is_required_in_the_body(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)

    assert api.post(f"/api/domains/{domain['id']}/offensive/runs", json={}).status_code == 422
    assert api.post(f"/api/domains/{domain['id']}/offensive/runs", json={"confirmed": "yes"}).status_code == 422
    assert queued_runs == []


def test_a_domain_that_is_not_a_lab_is_never_attacked(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)
    api.put(f"/api/domains/{domain['id']}/lab-target", json={"lab_target": False})

    response = start(api, domain["id"])

    assert response.status_code == 403
    assert response.json()["detail"] == NOT_LAB_TARGET
    assert queued_runs == []


def test_a_pulled_record_refuses_the_run(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)
    fake_dns(monkeypatch, [])

    response = start(api, domain["id"])

    assert response.status_code == 403
    assert response.json()["detail"] == OWNERSHIP_WITHDRAWN
    assert queued_runs == []


def test_a_lab_without_url_cannot_start_a_run(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch, lab_url=None)

    assert start(api, domain["id"]).status_code == 409
    assert queued_runs == []


def test_only_one_active_run_per_domain(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)
    start(api, domain["id"])

    assert start(api, domain["id"]).status_code == 409
    assert len(queued_runs) == 1


# ---------- stopping ----------


def test_stopping_a_queued_run_ends_it_at_once(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)
    run_id = start(api, domain["id"]).json()["id"]

    run = api.post(f"/api/offensive/runs/{run_id}/stop").json()

    assert run["status"] == "stopped"
    assert run["stopped_reason"] == KILLED
    # and a new run can start
    assert start(api, domain["id"]).status_code == 201


def test_the_kill_switch_stops_every_active_run(api, monkeypatch, queued_runs):
    # each run starts while its own domain's record is the one in the fake DNS
    first = start(api, lab_domain(api, monkeypatch)["id"]).json()["id"]
    second_domain = lab_domain(api, monkeypatch, name="lab2.badsecurityinc.be", lab_url="http://lab2.badsecurityinc.be")
    ids = [first, start(api, second_domain["id"]).json()["id"]]

    assert api.post("/api/offensive/kill").json() == {"stopped": 2}
    assert [api.get(f"/api/offensive/runs/{i}").json()["status"] for i in ids] == ["stopped", "stopped"]
    # pressing it again finds nothing left to stop
    assert api.post("/api/offensive/kill").json() == {"stopped": 0}


def test_runs_are_listed_newest_first(api, monkeypatch, queued_runs):
    domain = lab_domain(api, monkeypatch)
    first = start(api, domain["id"]).json()["id"]
    api.post(f"/api/offensive/runs/{first}/stop")
    second = start(api, domain["id"]).json()["id"]

    runs = api.get(f"/api/domains/{domain['id']}/offensive/runs").json()

    assert [run["id"] for run in runs] == [second, first]


def test_an_unknown_run_is_404(api):
    assert api.get("/api/offensive/runs/999").status_code == 404
    assert api.post("/api/offensive/runs/999/stop").status_code == 404
