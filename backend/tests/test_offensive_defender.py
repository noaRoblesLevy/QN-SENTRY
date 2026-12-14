"""Tests for the defender view knowledge base (#109)."""

from qnsentry.offensive import attack, chain, defender

VISIBILITIES = {defender.LOGGED, defender.PARTIAL, defender.NOT_LOGGED}


def test_every_catalog_step_has_its_own_defender_view():
    # A new catalog step must say how a defender sees it, not silently fall back to its technique
    for entry in chain.catalog():
        assert entry.step.name in defender.STEPS, entry.step.name


def test_every_known_technique_has_a_defender_view():
    for technique_id in attack.TECHNIQUES:
        assert technique_id in defender.TECHNIQUES, technique_id


def test_every_entry_is_complete():
    for view in [*defender.STEPS.values(), *defender.TECHNIQUES.values()]:
        assert view.log_source and view.example and view.detection
        assert view.visibility in VISIBILITIES
        assert view.visibility in defender.VISIBILITY_LABELS


def test_stored_result_name_and_catalog_name_give_the_same_view():
    assert defender.view("Weak password guessing", "T1110") is defender.view("Admin password guessing", "T1110")
    assert defender.view("SQL injection data exfiltration", "T1190") is defender.view("SQL injection data extraction", "T1190")


def test_two_steps_with_one_technique_can_look_different_to_a_defender():
    # Both are T1190, but the login payload is in a POST body the access log does not record
    bypass = defender.view("SQL injection login bypass", "T1190")
    union = defender.view("SQL injection data exfiltration", "T1190")
    assert bypass.visibility == defender.PARTIAL
    assert union.visibility == defender.LOGGED
    assert "UNION" in union.example


def test_a_step_without_its_own_entry_falls_back_to_its_technique():
    assert defender.view("Some future SSH step", "T1021") is defender.TECHNIQUES["T1021"]


def test_an_unknown_step_and_technique_get_a_safe_fallback():
    view = defender.view("Mystery step", "T9999")
    assert view.visibility == defender.NOT_LOGGED
    assert "not in the defender knowledge base" in view.detection


def test_coverage_counts_each_visibility_level():
    counts = defender.coverage(
        [
            ("SQL injection data exfiltration", "T1190"),
            ("SQL injection login bypass", "T1190"),
            ("Root-only loot collection", "T1005"),
            ("Mystery step", "T9999"),
        ]
    )
    assert counts == {defender.LOGGED: 2, defender.PARTIAL: 1, defender.NOT_LOGGED: 1}


def test_the_examples_are_werkzeug_lines_as_logged_not_percent_encoded():
    # Checked against the portal's real log of a full run: Werkzeug writes ' and ; as sent
    union = defender.view("SQL injection data extraction", "T1190").example
    assert "q=zzz'+UNION+SELECT" in union and "%27" not in union
    assert union.startswith(f"{defender.ATTACKER_IP} - - [")


def test_post_exploitation_through_the_web_shell_is_in_the_access_log():
    # The captured run showed the injected sudo and file-read commands in the access log
    assert "sudo" in defender.view("Privilege escalation via sudo misconfiguration", "T1068").example
    assert "/root/flag.txt" in defender.view("Root-only loot collection", "T1005").example
