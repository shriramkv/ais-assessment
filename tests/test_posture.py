from datetime import datetime, timezone

from ais.posture import GATE_CAP, ROOT, WEIGHTS, load, remediation, score_agent, score_all

NOW = datetime(2026, 12, 23, tzinfo=timezone.utc)
CLEAN = {"credential_created": NOW.isoformat(), "rotation_days": "1", "rotation_automated": "true",
         "scopes_granted": "crm.read", "scopes_used_90d": "crm.read", "owner": "a", "backup_owner": "b",
         "logging": "full", "data_sensitivity": "public"}


def score(**changes):
    return score_agent("x", {**CLEAN, **changes}, NOW)


def test_bounds():
    assert sum(WEIGHTS.values()) == 100
    assert score()["posture_score"] == 100
    assert score_agent("empty", {}, NOW)["posture_score"] == 0


def test_each_field_costs_exactly_its_weight_at_worst():
    worst = {"scope_breadth": {"scopes_granted": "crm.*"}, "data_sensitivity": {"data_sensitivity": "restricted"},
             "credential_age": {"credential_created": "2020-01-01T00:00:00+00:00"},
             "ownership": {"owner": ""}, "logging": {"logging": "none"}, "rotation": {"rotation_days": ""}}
    for field, change in worst.items():
        assert score(**change)["posture_score"] == 100 - WEIGHTS[field]


def test_bad_metadata_is_scored_as_worst_case():
    for value in ("not a date", "2030-01-01T00:00:00+00:00", "2026-12-01T00:00:00"):
        assert score(credential_created=value)["risks"]["credential_age"] == 1
    for value in ("0", "-5", "nan"):
        assert score(rotation_days=value)["risks"]["rotation"] == 1


def test_gate_stops_good_fields_hiding_a_fatal_gap():
    assert score(logging="none")["posture_score"] == 85
    assert score(logging="none", data_sensitivity="restricted")["posture_score"] == GATE_CAP


def test_sample_ranking_and_remediation():
    results = score_all(*load(ROOT / "data" / "sample_aibom.json"))
    assert results[0]["agent"] == "legacy-rpa-bot"
    fixes = remediation(results)
    flags = [f["closes_gate"] for f in fixes]
    assert flags == sorted(flags, reverse=True)
    assert all(f["field"] != "data_sensitivity" for f in fixes)
