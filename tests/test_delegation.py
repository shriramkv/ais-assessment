import time

import httpx
import pytest

from ais import policy
from ais.crypto import SigningKey, make_dpop
from ais.demo import exploit, outcome, run_workflow, verify_fix
from ais.stack import Stack


@pytest.fixture(scope="module")
def fixed():
    with Stack(vulnerable=False) as stack:
        yield stack


def test_exploit_succeeds_on_vulnerable_stack():
    with Stack(vulnerable=True) as stack:
        for item in exploit(stack):
            assert item["actual"] == item["expected"], item["check"]


def test_fix_blocks_every_attack_and_keeps_the_workflow(fixed):
    for item in verify_fix(fixed):
        assert item["actual"] == item["expected"], item["check"]


def crm_call(stack, token, proof):
    return outcome(httpx.post(f"{stack.crm_url}/accounts/read", json={"account_id": "acme"},
                              headers={"Authorization": f"DPoP {token}", "DPoP": proof}))


def crm_token(stack, **changes):
    """A correctly signed CRM token with chosen claims altered."""
    key = stack.agents[policy.SAAS_AGENT].key
    claims = {"sub": policy.USER, "aud": policy.CRM_API, "scope": "crm.read",
              "exp": int(time.time()) + 60, "cnf": {"jkt": key.jkt},
              "act": {"iss": policy.ISSUER, "sub": policy.SAAS_AGENT}, **changes}
    return key, stack.auth._issue(**claims)


@pytest.mark.parametrize("changes, expected", [
    ({}, "200"),
    ({"aud": policy.PLANNER}, "401 invalid_token"),
    ({"exp": 1}, "401 invalid_token"),
    ({"cnf": None}, "401 invalid_token"),
    ({"act": None}, "403 actor_unauthorized"),
    ({"act": {"sub": policy.TOOL_AGENT}}, "403 actor_unauthorized"),
    ({"scope": "crm.export"}, "403 insufficient_scope"),
])
def test_crm_checks_each_claim(fixed, changes, expected):
    key, token = crm_token(fixed, **changes)
    assert crm_call(fixed, token, make_dpop(key, "POST", f"{fixed.crm_url}/accounts/read", token)) == expected


def test_proof_is_tied_to_url_method_and_token(fixed):
    key, token = crm_token(fixed)
    url = f"{fixed.crm_url}/accounts/read"
    for proof in (make_dpop(key, "GET", url, token), make_dpop(key, "POST", url + "x", token),
                  make_dpop(key, "POST", url, "another-token"), make_dpop(key, "POST", url), "garbage"):
        assert crm_call(fixed, token, proof) == "401 invalid_dpop_proof"


def test_token_signed_by_another_issuer_is_rejected(fixed):
    key, _ = crm_token(fixed)
    forged = SigningKey().sign({"iss": policy.ISSUER, "aud": policy.CRM_API, "sub": policy.USER,
                                "exp": int(time.time()) + 60}, "at+jwt", kid=fixed.auth.key.jkt)
    assert crm_call(fixed, forged, make_dpop(key, "POST", f"{fixed.crm_url}/accounts/read", forged)) \
        == "401 invalid_token"


def test_unregistered_agent_cannot_exchange(fixed):
    run_workflow(fixed)
    tool = fixed.agents[policy.TOOL_AGENT]
    real_key, tool.key = tool.key, SigningKey()
    try:
        reply = tool.exchange(tool.seen_tokens[-1], policy.SAAS_AGENT, "crm.read")
    finally:
        tool.key = real_key
    assert outcome(reply) == "401 invalid_client"


def test_editing_the_audit_log_is_detected(fixed):
    run_workflow(fixed)
    entry = fixed.crm.audit.entries[-1]
    original, entry["subject"] = entry["subject"], "someone.else@corp.example"
    assert not fixed.crm.audit.intact()
    entry["subject"] = original
    assert fixed.crm.audit.intact()
