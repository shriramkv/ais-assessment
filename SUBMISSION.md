# Submission: identity and delegation for autonomous agents

## Answers in brief

1. **Which patterns are safe?** Give each agent its own identity. At every hop, exchange the token for one that is narrower, short-lived, addressed to a single receiver and bound to the agent's key. Never forward the user's token.
2. **Which IETF work applies?** `draft-ietf-wimse-aims-01` for the overall architecture and `draft-ietf-oauth-actor-profile-00` for recording who acted for whom. Both are unfinished, so build on the published RFCs and track the drafts.
3. **How should posture be scored?** Use a weighted score over six AIBoM fields, with hard limits so a good average cannot hide a fatal gap.

## The vulnerability and the fix

The demo implements token passthrough. The planner receives a user token and forwards it through the tool agent and SaaS agent to a CRM. The vulnerable CRM checks signature, issuer, expiry and scope, but not audience. That looks thorough, and it is why this flaw survives review.

A compromised tool agent, which needs only `crm.read`, replays the token and exports every account. The audit log shows only the employee.

| Fix | Attack it stops |
|---|---|
| Every receiver checks audience | User's token replayed at the CRM |
| Subject token must be addressed to the agent exchanging it | Agent exchanging a token it captured |
| Policy lists permitted agent-to-audience pairs | Tool agent going straight to the CRM |
| Scope can only shrink at each exchange | Tool agent requesting `crm.export` |
| DPoP binding with single-use proofs | Leaked token, or captured request replayed |
| Receiver authorizes the current actor | Valid token presented by the wrong agent |

The tests attack the fixed stack with the tool agent's own private key as well as with stolen tokens, because a compromised agent has both. The legitimate workflow still succeeds.

## Identity design

### Comparing the approaches

Token exchange and sender-constrained tokens are often presented as alternatives. They answer different questions. Exchange decides **what authority moves to the next hop**. Sender constraint decides **who can use the resulting token**.

| Approach | Strengths | Weaknesses |
|---|---|---|
| A. Forward the user's token | Simple | Full user authority at every hop, no attribution. Reject |
| B. Token exchange, bearer result (RFC 8693) | Narrows audience and scope, records the actor | A leaked token works for anyone until expiry. Adds a round trip per hop |
| C. Short-lived, scoped, sender-constrained token without exchange | Theft-resistant, fewer calls | Safe for one hop. Across several, the token cannot be passed on, and there is no record of the chain |
| **D. Exchange at each hop, sender-constrained result** | Limits authority, resists theft, attributes actions | Most moving parts. Authorization server becomes critical infrastructure |

**Recommendation: D for any chain with more than one agent, and C where one agent calls one API.**

### DPoP or mutual TLS

| | DPoP (RFC 9449) | mTLS-bound tokens (RFC 8705) |
|---|---|---|
| Proof made at | Application layer | TLS layer |
| Through proxies and gateways | Works if the original URL is known | Breaks where TLS ends, unless the certificate is forwarded securely |
| Main cost | Replay cache and a signature per request | Certificate issuance and rotation |
| Best fit | SaaS and cross-organization calls | Internal services with managed workload certificates |

I would use mTLS between internal agents where a certificate platform exists, and DPoP towards SaaS. The demo uses DPoP throughout so it runs without a certificate authority. Neither helps if the agent's key is stolen, so keys belong in a KMS or HSM, out of the model's reach.

### Rules for the customer

- The user is `sub`, the agent is `act`. An agent never impersonates a user.
- Delegated tokens live for minutes or less. The demo uses 60 seconds.
- Policy sets a ceiling per agent and audience, whatever the user holds.
- High-impact actions need approval through the authorization server, not a button inside the agent.
- Many SaaS products cannot validate DPoP or `act`. Put a gateway in front that does, and keep the SaaS credential inside it.

**Trade-off accepted:** three exchanges per request add latency, and an authorization server outage stops all agents. I consider failing closed right for a regulated customer.

## Emerging standards

Status was checked on the IETF Datatracker on 22 December 2026. Internet-Drafts are works in progress and can change or expire.

### `draft-ietf-wimse-aims-01`: AI Identity Management System

**Status:** WIMSE working group document, 2 November 2026, expires 6 May 2027. The cover page says Informational. It replaces `draft-klrc-aiagent-auth`.

**Summary:** It applies existing standards to agents instead of inventing a protocol. Each agent has one unique identifier and short-lived credentials bound to it, and the model must not have access to them (sections 6 to 8). It covers OAuth delegation, transaction tokens, cross-domain access and audit fields (sections 10 and 11). A confirmation in a local interface does not count as authorization (10.8).

**Gaps for AIS:**
- Forwarding access tokens is called an anti-pattern, but in a note, not a requirement (10.9). Sender constraint is optional (10.4).
- There are no explicit rules for agent-to-agent delegation chains.
- Posture assessment is expected at provisioning, but no method or evidence format is required (8). It does not mention AIBoM or scoring. AIS could fill this space.

### `draft-ietf-oauth-actor-profile-00`: OAuth Actor Profile for Delegation

**Status:** OAuth working group document, 18 December 2026, expires 21 June 2027. The header says Standards Track. It replaces `draft-mcguinness-oauth-actor-profile`.

**Summary:** RFC 8693 defined the `act` claim but left much of its use open. This draft specifies its structure, nesting, issuance and validation. An actor is identified by issuer and subject together (3.4), and the outermost actor is the current one (3.6). It warns that checking only the user when an actor is present creates a confused deputy (13.3).

**Gaps for AIS:**
- Earlier actors are not signed individually. The chain is only as trustworthy as the latest issuer (13.1), and earlier actors are informational, not a basis for access decisions (3.6.1).
- A token can be rebound to a new key without proof that the previous holder agreed (13.8).
- Revoking a token does not revoke tokens already derived from it (13.11).

The demo borrows this draft's actor structure, outermost-actor check and `actor_unauthorized` error. It does not claim conformance, and it shares the first two gaps. Short lifetimes reduce the third.

## Posture scoring

`posture = 100 - sum(weight x risk)`. Each risk runs from 0 to 1, and higher posture is better.

| Field | Weight | Why |
|---|---|---|
| Scope breadth | 25 | Sets the blast radius of any compromise. Combines unused and privileged scopes |
| Data sensitivity | 20 | Sets the harm caused |
| Credential age | 15 | Longer exposure to theft |
| Ownership | 15 | Without an owner, nothing else gets fixed |
| Logging | 15 | Without it, misuse is neither detected nor proven |
| Rotation | 10 | Overlaps with credential age, so weighted lower to limit double counting |

Three design choices matter more than the exact weights:

- **Missing data scores as worst case.** Otherwise, leaving a field out would improve the score.
- **Hard limits.** An agent handling confidential or restricted data with no owner, logging or rotation is capped at 40. In the sample, `contract-reviewer` would otherwise score 61.2 despite logging nothing about restricted documents.
- **Sensitivity affects priority, not the to-do list.** It is not a defect to fix, so it multiplies the points a fix would recover. Fixes that lift a hard limit come first.

In the sample, `legacy-rpa-bot` scores lowest at 6.0, and logging for `contract-reviewer` ranks as the first fix. Moving each weight up and down by 25% left the worst three agents unchanged in all 12 trials, and the full order in 9. The hard limits contribute to that stability.

**Limits:** the weights are expert judgement, not fitted to incident data. The score trusts what the AIBoM declares, so production should compare it with the identity provider and logs.
