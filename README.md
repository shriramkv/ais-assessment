# The Master Key Problem

**Safe identity and delegation for AI agents**

> You lend a courier your house key to fetch one document from the study. He is busy, so he passes the
> key to a helper. The helper passes it to a driver. The document arrives, and everyone is happy.
>
> That evening, you find the safe empty. The key was real, so the lock never complained. The visitor
> book has a single name in it: **yours**.

Companies are about to repeat this mistake with AI agents. This project shows how it happens, builds
the fix, and then attacks the fix to prove that it holds.

**In a hurry?** With Python 3.11 or newer, one command runs everything. No Docker, API key or account needed.

```bash
make run          # or: python3 run.py
```

**Prefer to click through it?** Open [docs/demo.html](docs/demo.html) in a browser after cloning. It tells the
story in nine short scenes, lets you try eight attacks yourself, and works offline. It replays recorded
results, while `make run` produces them live. GitHub shows HTML files as source, so open it locally.

![Before, one master key is handed from person to person and opens every room. After, each person gets a separate pass and only one room opens.](docs/story.svg)

## The story, in software

Asha, an employee, asks an AI agent to look up one customer. Her access token is the house key: it can
read customers, **export every customer** and administer the CRM. The planner agent passes it to a tool
agent, which passes it to a SaaS agent, which calls the CRM.

The task gets done. But the tool agent has been compromised, and it now holds a key to everything.

| In the story | In the project | Technical name |
|---|---|---|
| The house key | Asha's access token | OAuth access token |
| Courier, helper, driver | Planner, tool and SaaS agents | Delegation chain |
| Handing the same key along | Forwarding Asha's token | Token passthrough |
| The front desk that issues passes | Authorization server | Token exchange, RFC 8693 |
| "Valid only at this stop" | The CRM rejects tokens meant for others | Audience, `aud` |
| "Study only" | `crm.read`, never `crm.export` | Scope |
| A pass that works only for its holder | Agent proves it holds a private key | DPoP, RFC 9449 |
| A pass that expires in a minute | 60-second tokens | `exp` |
| A visitor book with every name | Audit log lists all three agents | Actor chain, `act` |

## Act 1: the theft

The vulnerable CRM is not careless. It checks the token's signature, issuer, expiry and scope. It
misses one question: **was this token meant for me?** The tool agent sends Asha's token straight to
the export endpoint and leaves with every record.

![On the vulnerable stack, the tool agent replays the user's token and exports all accounts. On the fixed stack, each attempt is refused.](docs/attack.svg)

## Act 2: a pass for every step

In the fixed version, Asha's token never travels beyond the planner. Before each step, the agent goes
to the front desk and swaps what it holds for a new pass. The front desk applies four rules:

1. The pass you hand in must have been issued **to you**.
2. You may only delegate to agents or services **on your list**.
3. Permissions can **shrink, never grow**.
4. Your name goes **in the book**, in front of those who came before you.

![A comparison of the four tokens. The user stays the same while audience, scope, lifetime, key and actor become specific to each hop.](docs/tokens.svg)

## Act 3: the thief tries again

The fixed stack is then attacked, including with the compromised agent's own private key.

| The thief tries to | Result |
|---|---|
| Use Asha's original token at the CRM | `401 invalid_token` |
| Use a leaked CRM token without a key | `401 invalid_token` |
| Use a leaked CRM token with his own key | `401 invalid_dpop_proof` |
| Resend a captured request | `401 invalid_dpop_proof` |
| Swap Asha's token at the front desk | `400 invalid_grant` |
| Skip the SaaS agent and ask for a CRM token | `400 invalid_target` |
| Ask for permission to export | `400 invalid_scope` |

Asha's lookup still works throughout.

**What the fix does not do:** a compromised agent can still use the narrow access it legitimately has,
and `crm.read` covers every account. The fix contains the damage, it does not make agents trustworthy.
[THREAT_MODEL.md](THREAT_MODEL.md) lists the remaining risks.

## How it is built

![Five services: an authorization server, three agents and a CRM API with an audit log. A separate posture scorer reads the AIBoM.](docs/architecture.svg)

## Epilogue: who else holds a master key?

Fixing one chain is not enough if other agents still carry old, broad or ownerless credentials. The
posture scorer reads an AI bill of materials (AIBoM) and scores each agent on scope breadth, data
sensitivity, credential age, ownership, logging and rotation. It then ranks the fixes.

![Posture scores: legacy-rpa-bot 6.0, payroll-assistant 26.3, contract-reviewer 40.0, invoice-matcher 56.5, tool-agent 57.7, marketing-writer 60.5, saas-agent 85.7, planner-agent 93.8.](docs/posture.svg)

An agent that handles confidential or restricted data without an owner, logging or rotation cannot
score above 40, however good its other fields are.

## Read next

| Document | Contents |
|---|---|
| [SUBMISSION.md](SUBMISSION.md) | Identity design, IETF draft survey, scoring rationale |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Data-flow diagram, trust boundaries, threat table |

## Run it yourself

Prerequisites: **Python 3.11 or newer** (with `venv` and `pip`) and access to PyPI on the first
run. `make` is optional. No Docker, API key or external account is needed.

```bash
make run          # or: python3 run.py
```

The first run creates `.venv` and installs the pinned versions in `requirements.txt`. The command
starts the vulnerable stack and exploits it, starts the fixed stack and attacks it again, scores
the sample AIBoM, and exits with status 0 only if every check behaves as expected.

On Debian or Ubuntu, install `python3-venv` if virtual environment creation fails. On Windows,
use `py run.py`.

| Command | Without make | Output |
|---|---|---|
| `make run` | `python3 run.py` | `outputs/exploit_report.json`, `outputs/posture_scores.json`, `outputs/remediation.csv` |
| `make score` | `python3 run.py score` | `outputs/posture_scores.json`, `outputs/remediation.csv` |
| `make test` | `python3 run.py test` | Test results on screen |
| `make serve` | `python3 run.py serve` | Fixed stack on 127.0.0.1, ports 8100 to 8104 |

To score another file: `python3 run.py score path/to/aibom.json`

To call the running service by hand, start `make serve` and use a second terminal:

```bash
TOKEN=$(curl -s -X POST http://127.0.0.1:8100/demo/user-token | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

# The intended path works
curl -s -X POST http://127.0.0.1:8101/invoke -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"account_id":"acme"}'

# The original exploit is refused with invalid_token
curl -s -X POST http://127.0.0.1:8104/accounts/export -H "Authorization: Bearer $TOKEN"
```

## Structure

```
run.py                 single entry point
ais/policy.py          every authorization rule: who may delegate to whom, and for what
ais/auth_server.py     authorization server: agent authentication and token exchange
ais/validation.py      token checks, with the vulnerable and fixed versions side by side
ais/agents.py          planner, tool and SaaS agents
ais/saas_api.py        mock CRM and hash-chained audit log
ais/crypto.py          keys, JWT signing, DPoP proofs, replay cache
ais/stack.py           starts the five services as real HTTP servers
ais/demo.py            exploit and verification
ais/posture.py         AIBoM scorer and remediation ranking
data/sample_aibom.json eight invented agents in CycloneDX 1.6 shape
docs/                  README figures and the interactive story, demo.html
tests/                 test suite
```

## Sample data

All users, accounts and agents are invented. CycloneDX has no built-in fields for the six posture
inputs, so they are carried in its `properties` list under an `ais:` prefix. Credential age is measured
from the BOM's own timestamp, so scores are the same whenever the scorer is run.

## Limits of the demo

- Agents follow fixed logic instead of calling an LLM. The flaw is in token handling, so this
  keeps the result repeatable and removes the need for an API key.
- Services use HTTP on the loopback interface. Production needs TLS throughout.
- Keys and replay caches are in memory. Production needs a KMS or HSM for keys and a shared
  replay cache if a service runs as several instances.
- `/demo/user-token` replaces a real login. The user's token is a bearer token on the first hop.
- The vulnerable code path is reachable only from the demo and tests. Do not deploy it.

An AI coding assistant was used, as the assessment permits.
