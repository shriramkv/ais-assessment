"""Runs the exploit, shows the fix stopping it, then scores the sample AIBoM."""
import json
import sys
from pathlib import Path

import httpx

from . import policy, posture
from .crypto import SigningKey, make_dpop
from .stack import Stack

OUTPUTS = Path(__file__).resolve().parent.parent / "outputs"


def run_workflow(stack: Stack) -> httpx.Response:
    user_token = httpx.post(f"{stack.as_url}/demo/user-token").json()["access_token"]
    return httpx.post(stack.planner_url, json={"account_id": "acme"},
                      headers={"Authorization": f"Bearer {user_token}"})


def outcome(reply: httpx.Response) -> str:
    error = reply.json().get("error")
    return f"{reply.status_code} {error}" if error else str(reply.status_code)


def exploit(stack: Stack) -> list[dict]:
    """The attacker controls tool-agent, whose job needs only crm.read."""
    results = [{"check": "Normal workflow reads one account", "expected": "200",
                "actual": outcome(run_workflow(stack))}]
    stolen = stack.agents[policy.TOOL_AGENT].seen_tokens[-1]
    reply = httpx.post(f"{stack.crm_url}/accounts/export",
                       headers={"Authorization": f"Bearer {stolen}"})
    results.append({"check": "EXPLOIT: tool-agent replays the user's planner token to export all accounts",
                    "expected": "200", "actual": outcome(reply),
                    "records_stolen": len(reply.json().get("exported", []))})
    results.append({"check": "EXPLOIT: audit log cannot name the agent that did it",
                    "expected": "[]", "actual": str(stack.crm.audit.entries[-1]["actor_chain"])})
    return results


def verify_fix(stack: Stack) -> list[dict]:
    results = []

    def check(name: str, expected: str, actual: str) -> None:
        results.append({"check": name, "expected": expected, "actual": actual})

    read, export = f"{stack.crm_url}/accounts/read", f"{stack.crm_url}/accounts/export"
    planner, tool, saas = (stack.agents[n] for n in
                           (policy.PLANNER, policy.TOOL_AGENT, policy.SAAS_AGENT))

    check("Normal workflow still works", "200", outcome(run_workflow(stack)))
    check("Audit log names every agent in the chain", "['saas-agent', 'tool-agent', 'planner-agent']",
          str(stack.crm.audit.entries[-1]["actor_chain"]))
    user_token, tool_token = planner.seen_tokens[-1], tool.seen_tokens[-1]
    check("tool-agent never receives the user's token", "True", str(user_token != tool_token))

    # The original exploit, given the user's token anyway.
    check("Original exploit: user's token sent to the CRM", "401 invalid_token", outcome(
        httpx.post(export, headers={"Authorization": f"Bearer {user_token}"})))

    # A CRM token leaked from saas-agent, without its private key.
    sent = saas.sent_requests[-1]
    crm_token = sent["Authorization"].partition(" ")[2]
    check("Leaked CRM token used as a bearer token", "401 invalid_token", outcome(
        httpx.post(read, headers={"Authorization": f"Bearer {crm_token}"}, json={"account_id": "acme"})))
    check("Leaked CRM token with the attacker's own key", "401 invalid_dpop_proof", outcome(
        httpx.post(read, json={"account_id": "acme"}, headers={
            "Authorization": f"DPoP {crm_token}",
            "DPoP": make_dpop(SigningKey(), "POST", read, crm_token)})))
    check("Captured request replayed unchanged", "401 invalid_dpop_proof", outcome(
        httpx.post(read, headers=sent, json={"account_id": "acme"})))

    # Attacker fully controls tool-agent, including its private key.
    check("Compromised tool-agent exchanges the user's token", "400 invalid_grant", outcome(
        tool.exchange(user_token, policy.SAAS_AGENT, "crm.read")))
    check("Compromised tool-agent asks for a CRM token directly", "400 invalid_target", outcome(
        tool.exchange(tool_token, policy.CRM_API, "crm.read")))
    check("Compromised tool-agent asks for export scope", "400 invalid_scope", outcome(
        tool.exchange(tool_token, policy.SAAS_AGENT, "crm.export")))

    # The last agent in the chain, using its valid token beyond its scope.
    check("saas-agent calls export with its valid token", "403 insufficient_scope", outcome(
        httpx.post(export, headers={"Authorization": f"DPoP {crm_token}",
                                    "DPoP": make_dpop(saas.key, "POST", export, crm_token)})))

    stack.auth.disabled.add(policy.TOOL_AGENT)
    check("Disabling tool-agent stops the whole chain", "502 delegation_failed", outcome(run_workflow(stack)))
    stack.auth.disabled.clear()
    check("Audit hash chain is intact", "True", str(stack.crm.audit.intact()))
    return results


def show(title: str, results: list[dict]) -> bool:
    print(f"\n{title}\n{'-' * len(title)}")
    for item in results:
        item["passed"] = item["expected"] == item["actual"]
        print(f"[{'PASS' if item['passed'] else 'FAIL'}] {item['check']}\n       -> {item['actual']}")
    return all(item["passed"] for item in results)


def main() -> int:
    OUTPUTS.mkdir(exist_ok=True)
    with Stack(vulnerable=True) as stack:
        before = exploit(stack)
    with Stack(vulnerable=False) as stack:
        after = verify_fix(stack)
    ok = show("1. Vulnerable stack: token passthrough", before)
    ok &= show("2. Fixed stack: token exchange + DPoP", after)
    (OUTPUTS / "exploit_report.json").write_text(
        json.dumps({"vulnerable": before, "fixed": after}, indent=2) + "\n")
    print("\n3. Agent posture\n----------------")
    posture.main()
    print(f"\nResult: {'all checks passed' if ok else 'SOME CHECKS FAILED'}. Files are in outputs/")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
