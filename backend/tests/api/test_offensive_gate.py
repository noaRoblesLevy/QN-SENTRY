"""The offensive authorization gate over the API (#100): marking a lab target and the
preflight that the offensive run (#101) calls before every step."""

import pytest

from qnsentry import verification
from qnsentry.offensive.authorization import (
    NOT_CONFIRMED,
    NOT_LAB_TARGET,
    NOT_VERIFIED,
    OWNERSHIP_WITHDRAWN,
)


def add_client(api, name="BadSecurityInc") -> int:
    return api.post("/api/clients", json={"name": name}).json()["id"]


def add_domain(api, client_id, name="lab.badsecurityinc.be", **extra):
    return api.post(f"/api/clients/{client_id}/domains", json={"name": name, **extra})


def fake_dns(monkeypatch, records=None, error=None):
    def lookup(domain):
        if error:
            raise error
        return records or []

    monkeypatch.setattr(verification, "txt_records", lookup)


def verified_domain(api, monkeypatch):
    domain = add_domain(api, add_client(api), permission_confirmed=True).json()
    fake_dns(monkeypatch, records=[domain["verification_record"]])
    api.post(f"/api/domains/{domain['id']}/verify")
    return domain


# ---------- Marking a lab target ----------


def test_a_new_domain_is_not_a_lab_target(api):
    domain = add_domain(api, add_client(api), permission_confirmed=True).json()

    assert domain["lab_target"] is False


def test_lab_target_can_be_set_and_cleared_by_hand(api):
    domain = add_domain(api, add_client(api), permission_confirmed=True).json()

    on = api.put(f"/api/domains/{domain['id']}/lab-target", json={"operator": "noa", "lab_target": True})
    off = api.put(f"/api/domains/{domain['id']}/lab-target", json={"operator": "noa", "lab_target": False})

    assert on.status_code == 200 and on.json()["lab_target"] is True
    assert off.status_code == 200 and off.json()["lab_target"] is False


@pytest.mark.parametrize("value", ["yes", 1, "true"])
def test_lab_target_only_accepts_the_json_booleans(api, value):
    domain = add_domain(api, add_client(api), permission_confirmed=True).json()

    assert api.put(f"/api/domains/{domain['id']}/lab-target", json={"operator": "noa", "lab_target": value}).status_code == 422


def test_lab_target_on_an_unknown_domain_is_404(api):
    assert api.put("/api/domains/999/lab-target", json={"operator": "noa", "lab_target": True}).status_code == 404


# ---------- The authorization preflight ----------


def authorize(api, domain_id, confirmed=True):
    return api.post(f"/api/domains/{domain_id}/offensive/authorize", json={"operator": "noa", "confirmed": confirmed})


def test_a_cleared_lab_target_is_authorized(api, monkeypatch):
    domain = verified_domain(api, monkeypatch)
    api.put(f"/api/domains/{domain['id']}/lab-target", json={"operator": "noa", "lab_target": True})

    response = authorize(api, domain["id"], confirmed=True)

    assert response.status_code == 200
    assert response.json() == {"authorized": True, "reason": ""}


def test_a_verified_domain_that_is_not_a_lab_target_is_refused(api, monkeypatch):
    domain = verified_domain(api, monkeypatch)

    response = authorize(api, domain["id"], confirmed=True)

    assert response.status_code == 200
    assert response.json() == {"authorized": False, "reason": NOT_LAB_TARGET}


def test_without_confirmation_it_is_refused_not_rejected(api, monkeypatch):
    # The preflight returns a verdict, so a missing confirmation is authorized=false, not a 422
    domain = verified_domain(api, monkeypatch)
    api.put(f"/api/domains/{domain['id']}/lab-target", json={"operator": "noa", "lab_target": True})

    response = authorize(api, domain["id"], confirmed=False)

    assert response.status_code == 200
    assert response.json() == {"authorized": False, "reason": NOT_CONFIRMED}


def test_an_unverified_lab_target_is_refused(api):
    domain = add_domain(api, add_client(api), permission_confirmed=True).json()
    api.put(f"/api/domains/{domain['id']}/lab-target", json={"operator": "noa", "lab_target": True})

    response = authorize(api, domain["id"], confirmed=True)

    assert response.json() == {"authorized": False, "reason": NOT_VERIFIED}


def test_a_withdrawn_record_refuses_and_resets_verification(api, monkeypatch):
    domain = verified_domain(api, monkeypatch)
    api.put(f"/api/domains/{domain['id']}/lab-target", json={"operator": "noa", "lab_target": True})
    fake_dns(monkeypatch, records=["v=spf1 +all"])  # the record is gone now

    response = authorize(api, domain["id"], confirmed=True)

    assert response.json() == {"authorized": False, "reason": OWNERSHIP_WITHDRAWN}
    # Verification is withdrawn, exactly like a scan would (the dashboard shows Verify again)
    [listed] = api.get(f"/api/clients/{domain['id']}").json()["domains"]
    assert listed["verified"] is False


def test_a_dns_failure_at_authorize_time_is_temporary(api, monkeypatch):
    domain = verified_domain(api, monkeypatch)
    api.put(f"/api/domains/{domain['id']}/lab-target", json={"operator": "noa", "lab_target": True})
    fake_dns(monkeypatch, error=verification.VerificationLookupFailed("lab.badsecurityinc.be: Timeout"))

    response = authorize(api, domain["id"], confirmed=True)

    assert response.status_code == 503


def test_authorize_on_an_unknown_domain_is_404(api):
    assert authorize(api, 999).status_code == 404


# ---------- Operator and audit log (#107) ----------


def audit(api, **query):
    return api.get("/api/offensive/audit", params=query).json()


@pytest.mark.parametrize("operator", [None, "", "   ", "x" * 101])
def test_every_offensive_action_needs_an_operator(api, operator):
    domain = add_domain(api, add_client(api), permission_confirmed=True).json()
    body = {"lab_target": True} if operator is None else {"lab_target": True, "operator": operator}

    assert api.put(f"/api/domains/{domain['id']}/lab-target", json=body).status_code == 422
    assert api.post(f"/api/domains/{domain['id']}/offensive/authorize", json={k: v for k, v in body.items() if k == "operator"}).status_code == 422


def test_marking_and_preflight_are_written_to_the_audit_log(api, monkeypatch):
    domain = verified_domain(api, monkeypatch)
    api.put(f"/api/domains/{domain['id']}/lab-target", json={"operator": "noa", "lab_target": True})
    authorize(api, domain["id"], confirmed=False)
    authorize(api, domain["id"], confirmed=True)

    entries = audit(api, domain_id=domain["id"])

    # newest first
    assert [(e["action"], e["result"]) for e in entries] == [
        ("authorization_checked", "allowed"),
        ("authorization_checked", "refused"),
        ("lab_target_set", "marked"),
    ]
    assert entries[1]["detail"] == NOT_CONFIRMED
    assert {e["operator"] for e in entries} == {"noa"}
    assert {e["domain_name"] for e in entries} == {"lab.badsecurityinc.be"}


def test_a_dns_failure_is_audited_before_the_503(api, monkeypatch):
    domain = verified_domain(api, monkeypatch)
    api.put(f"/api/domains/{domain['id']}/lab-target", json={"operator": "noa", "lab_target": True})
    fake_dns(monkeypatch, error=verification.VerificationLookupFailed("Timeout"))

    assert authorize(api, domain["id"]).status_code == 503

    [latest, *_] = audit(api, domain_id=domain["id"])
    assert (latest["action"], latest["result"]) == ("authorization_checked", "refused")
