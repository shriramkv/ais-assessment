# Threat model

## Scenario

An employee asks a planner agent for a customer record. The planner delegates to a tool agent, which
delegates to a SaaS agent, which calls a third-party CRM. The task needs one permission, `crm.read`.
The employee also holds `crm.export` and `crm.admin`.

**Assets:** the employee's delegated authority, customer records, agent private keys, audit evidence.

**Attackers considered:** someone who controls content an agent reads; someone who controls one agent,
including its key; someone who obtains a token from a log or proxy. A compromised authorization server is out of scope.

## Data-flow diagram

```mermaid
flowchart LR
  subgraph TB1["TB1: User"]
    U["Employee"]
  end
  subgraph TB2["TB2: Agent runtime"]
    P["Planner agent"]
    T["Tool agent"]
    S["SaaS agent"]
  end
  subgraph TB3["TB3: Identity control plane"]
    AS["Authorization server"]
    POL[("Delegation policy")]
  end
  subgraph TB4["TB4: Third-party SaaS"]
    API["CRM API"]
    D[("Customer records")]
    L[("Audit log")]
  end
  X["Untrusted content"]

  U -->|"F1 task + user token"| P
  X -.->|"F2 content read by agents"| P
  X -.->|"F2"| T
  P -->|"F3 task + token for tool agent"| T
  T -->|"F4 task + token for SaaS agent"| S
  S -->|"F5 API call + token for CRM"| API
  P & T & S <-->|"F6 token exchange"| AS
  AS --- POL
  API --- D
  API --> L
```

## Trust boundaries

| Boundary | Crossed by | What must hold |
|---|---|---|
| TB1 to TB2 | F1 | The token is issued to the planner and nobody else |
| Agent to agent, inside TB2 | F3, F4 | Each agent is its own trust zone. Sharing a network does not grant trust |
| TB2 to TB3 | F6 | The agent proves its identity with a private key. Policy decides, not the agent |
| TB2 to TB4 | F5 | The CRM checks audience, sender, actor and scope for itself |
| Untrusted content to TB2 | F2 | Content may influence a plan. It must never widen authority |

## Threats

Likelihood and impact are my judgement for this scenario before controls (H, M, L).

| ID | Threat | Flow | OWASP ASI | L / I | Control | Shown in code | Residual risk |
|---|---|---|---|---|---|---|---|
| T1 | **Token passthrough.** The user's token is forwarded along the chain, and a compromised tool agent replays it to export every account | F3 to F5 | ASI03 | H / H | A new token per hop, with audience checks at every receiver | Yes, exploit and fix | User token can still be replayed to the planner until it expires |
| T2 | **Confused deputy.** A low-privilege agent gets a more privileged one to act for it | F4, F5 | ASI03 | H / H | Policy lists permitted agent-to-audience pairs. Receiver authorizes the current actor and the user's scope together | Yes | An agent can still misuse the narrow access it legitimately has |
| T3 | **Goal hijack.** Instructions hidden in a ticket or web page redirect the planner to export data | F2 | ASI01 | H / H | Export is outside every agent's ceiling, so a hijacked plan cannot obtain it. Human approval for high-impact actions | Scope limit yes, injection and approval no | Hijacked agent can read the wrong account within `crm.read` |
| T4 | **Forged or replayed agent message.** An attacker poses as the planner, or resends a captured request | F3, F4 | ASI07 | M / H | DPoP proof tied to key, method, URL and token, usable once | Yes | The proof does not cover the request body, so TLS or message signing is still needed |
| T5 | **Stolen token.** A token leaks through a log, trace or proxy | F3 to F5 | ASI03 | H / M | Token is useless without the agent's key, and lasts 60 seconds | Yes | Theft of the key itself |
| T6 | **Cascading compromise.** One bad agent's output or authority spreads down the chain | F3 to F5 | ASI08 | M / H | Scope only shrinks, chain depth is capped, and disabling one agent stops new exchanges | Yes for authority, no for bad output | Issued tokens work for up to 60 seconds after an agent is disabled |
| T7 | **Tool misuse.** An agent uses a permitted tool in a harmful way, such as reading every account in a loop | F5 | ASI02 | M / M | Per-record authorization (RFC 9396), rate limits, anomaly detection | No, recommended | Slow abuse below the alert threshold |
| T8 | **Unattributable action.** Logs show only the user, so an agent's actions look like the employee's | F5 | ASI03 | H / M | Actor chain and correlation ID recorded in a hash-chained log | Yes | An operator who can rewrite the whole log can rebuild the hashes. Export them to separate storage |

## Priorities

1. **T1 and T2 first.** They turn any single compromised agent into full use of the employee's access.
2. **T3 next.** Prompt injection cannot be reliably prevented, so the design assumes it will succeed and
   limits what a hijacked agent can obtain.
3. **T7 is the largest gap left in the demo.** `crm.read` covers every account. Production should bind the
   token to the one account named in the task.
