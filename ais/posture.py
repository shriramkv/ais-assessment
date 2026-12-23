"""Agent posture scorer over a CycloneDX-shaped AIBoM.

posture = 100 - sum(weight x risk), with each risk between 0 (good) and 1 (bad).
Missing or invalid metadata scores 1: an unknown is treated as a finding, not a pass.
"""
import csv
import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEIGHTS = {"scope_breadth": 25, "data_sensitivity": 20, "credential_age": 15,
           "ownership": 15, "logging": 15, "rotation": 10}

MAX_CREDENTIAL_AGE_DAYS = 90
SENSITIVITY = {"public": 0.0, "internal": 0.3, "confidential": 0.7, "restricted": 1.0}
LOGGING = {"full": 0.0, "partial": 0.5, "none": 1.0}
PRIVILEGED = ("admin", "write", "export", "delete")
GATE_CAP = 40.0       # best score an agent can get while a gate is open

ACTIONS = {
    "scope_breadth": "Remove unused and privileged scopes; issue per-task scopes by token exchange",
    "credential_age": "Replace the credential now with a short-lived, sender-constrained one",
    "ownership": "Assign a named owner and a backup; disable the agent if nobody claims it",
    "logging": "Log subject, actor chain, action and decision to tamper-evident storage",
    "rotation": "Automate rotation, at least daily",
}


def credential_age_risk(props: dict, as_of: datetime) -> float:
    try:
        age = (as_of - datetime.fromisoformat(props["credential_created"])).total_seconds() / 86400
    except (KeyError, ValueError, TypeError):
        return 1.0
    return 1.0 if age < 0 else min(age / MAX_CREDENTIAL_AGE_DAYS, 1.0)


def rotation_risk(props: dict) -> float:
    try:
        days = float(props["rotation_days"])
    except (KeyError, ValueError):
        return 1.0
    if not days > 0:
        return 1.0
    interval = 0.0 if days <= 1 else 0.25 if days <= 30 else 0.5 if days <= 90 else 0.75
    return interval if props.get("rotation_automated") == "true" else max(interval, 0.75)


def scope_risk(props: dict) -> float:
    """60% share of granted scopes that went unused, 40% share that are privileged."""
    granted = set(props.get("scopes_granted", "").split())
    if not granted or any("*" in scope for scope in granted):
        return 1.0
    used = set(props.get("scopes_used_90d", "").split())
    unused = len(granted - used) / len(granted)
    privileged = sum(s.rsplit(".", 1)[-1] in PRIVILEGED for s in granted) / len(granted)
    return 0.6 * unused + 0.4 * privileged


def ownership_risk(props: dict) -> float:
    if not props.get("owner"):
        return 1.0
    return 0.0 if props.get("backup_owner") else 0.3


def score_agent(name: str, props: dict, as_of: datetime, weights: dict = WEIGHTS) -> dict:
    risks = {
        "scope_breadth": scope_risk(props),
        "data_sensitivity": SENSITIVITY.get(props.get("data_sensitivity"), 1.0),
        "credential_age": credential_age_risk(props, as_of),
        "ownership": ownership_risk(props),
        "logging": LOGGING.get(props.get("logging"), 1.0),
        "rotation": rotation_risk(props),
    }
    posture = 100 - 100 * sum(weights[f] * risks[f] for f in weights) / sum(weights.values())

    # A weighted average can hide one fatal gap behind several good fields.
    gates = []
    if risks["data_sensitivity"] >= 0.7:
        gates = [f"{f} fails on sensitive data" for f in ("ownership", "logging", "rotation")
                 if risks[f] == 1.0]
    if gates:
        posture = min(posture, GATE_CAP)
    return {"agent": name, "posture_score": round(posture, 1),
            "band": "good" if posture >= 80 else "fair" if posture >= 60 else
                    "poor" if posture > GATE_CAP else "critical",
            "gates": gates, "risks": {k: round(v, 3) for k, v in risks.items()}}


def remediation(results: list[dict]) -> list[dict]:
    """Rank fixes by points recovered, scaled up by the data at stake.
    Data sensitivity has no action of its own: it is impact, not a defect."""
    items = []
    for result in results:
        impact = 1 + result["risks"]["data_sensitivity"]
        for field, action in ACTIONS.items():
            points = WEIGHTS[field] * result["risks"][field]
            if points >= 1:
                gated = any(g.startswith(field) for g in result["gates"])
                items.append({"agent": result["agent"], "field": field, "closes_gate": gated,
                              "points": round(points, 1), "priority": round(points * impact, 1),
                              "action": action})
    items.sort(key=lambda i: (not i["closes_gate"], -i["priority"], i["agent"], i["field"]))
    return [{"rank": n, **item} for n, item in enumerate(items, 1)]


def load(path: Path) -> tuple[datetime, dict[str, dict]]:
    bom = json.loads(path.read_text())
    agents = {}
    for component in bom["components"]:
        props = {p["name"].removeprefix("ais:"): p["value"] for p in component.get("properties", [])}
        if props.get("kind") == "agent":
            agents[component["name"]] = props
    return datetime.fromisoformat(bom["metadata"]["timestamp"]), agents


def score_all(as_of: datetime, agents: dict, weights: dict = WEIGHTS) -> list[dict]:
    results = [score_agent(name, props, as_of, weights) for name, props in agents.items()]
    return sorted(results, key=lambda r: (r["posture_score"], r["agent"]))


def weight_sensitivity(as_of: datetime, agents: dict) -> dict:
    """Move each weight up and down by 25% and see whether the ranking changes."""
    base = [r["agent"] for r in score_all(as_of, agents)]
    same_order = same_worst_three = trials = 0
    for field in WEIGHTS:
        for factor in (0.75, 1.25):
            changed = {**WEIGHTS, field: WEIGHTS[field] * factor}
            order = [r["agent"] for r in score_all(as_of, agents, changed)]
            trials += 1
            same_order += order == base
            same_worst_three += set(order[:3]) == set(base[:3])
    return {"trials": trials, "same_full_order": same_order, "same_worst_three": same_worst_three}


def main(path: str | None = None) -> None:
    as_of, agents = load(Path(path) if path else ROOT / "data" / "sample_aibom.json")
    results = score_all(as_of, agents)
    fixes = remediation(results)
    stability = weight_sensitivity(as_of, agents)

    out = ROOT / "outputs"
    out.mkdir(exist_ok=True)
    (out / "posture_scores.json").write_text(json.dumps(
        {"as_of": as_of.isoformat(), "weights": WEIGHTS, "agents": results,
         "weight_sensitivity": stability}, indent=2) + "\n")
    with (out / "remediation.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["rank", "agent", "field", "closes_gate",
                                                    "points", "priority", "action"])
        writer.writeheader()
        writer.writerows(fixes)

    print(f"{'Agent':<22}{'Score':>6}  {'Band':<9}Open gates")
    for r in results:
        print(f"{r['agent']:<22}{r['posture_score']:>6}  {r['band']:<9}{'; '.join(r['gates']) or '-'}")
    print("\nTop five fixes")
    for f in fixes[:5]:
        print(f"{f['rank']}. {f['agent']} / {f['field']}: {f['action']}")
    print(f"\nWeights moved +/-25%: worst three unchanged in {stability['same_worst_three']} of "
          f"{stability['trials']} trials, full order in {stability['same_full_order']}")


if __name__ == "__main__":
    main(*sys.argv[1:2])
