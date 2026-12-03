# P3 — Cross-identity replay & authz matrix

**Status:** DONE — measurement engine (redesigned: the tool measures, the worker judges) · **Depends on:** P0 · **Completes:** north-star MVP

### Design: measure, don't judge

ARTEX's split is *the LLM decides what to try and what it means; code executes,
measures and guards*. The first P3 cut put judgement in code (`Compare` flags,
`Noisy` silently dropping endpoints, `report:true` auto-writing `BOLA/high`
findings around report_finding's dedup). That was wrong: only the worker that
designed the test knows which object is whose, which field proves access and
what a soft denial looks like on this app. A fixed heuristic flags `/me` and
caller-scoped lists, and misses a real IDOR whose body carries a timestamp.

So `authz/` is now a measuring instrument (`authz/observe.go`, pure, tested):
`Observe(baseline, probe, expect)` reports status, size, `same_body`, a
similarity in [0,1] (JSON leaf path=value Jaccard, else word tokens), a capped
JSON leaf diff (only-in-baseline / only-here / changed values) and which of the
**worker-supplied** `expect.owner_markers` / `deny_markers` appear. The markers
are the worker's own criteria applied mechanically, so a sweep stays cheap
without the engine inventing a rule. No verdict, no flags, nothing hidden.

Tool **`authz_matrix{from_seq, baseline, as[], control?, expect?, allow_mutating?}`**
(`agent/tools_authz.go`) rebuilds the captured request without its own
Cookie/Authorization, sends it as each identity via `identity.TrafficSender.SendAs`
and returns the baseline view, one observation per identity (+ control), the probe
order and a `how_to_judge` note. It records nothing: the worker records a confirmed
flaw with `report_finding`, `traffic_refs` = baseline/proof exchange ids, so it
goes through dedup and the normal finding workflow; the retester confirms.
Mutating methods (POST/PUT/PATCH/DELETE) are replayed by default (`allow_mutating`
defaults to true; the worker passes false to refuse) and probe the baseline
**last**, so the owner's send cannot change or delete the object before the other
identities are measured. No other guardrail: scope stays the only hard boundary.

### Exact evidence ids

Every probe carries the capture id of exactly its own exchange. `traffic.Replay`
already tagged each recorded replay with a single-use `X-ARTEX-Replay-Nonce` (stripped
by the proxy before forwarding, so the target never sees it); the proxy's
`sink.Response` now records the bypass flow via `recordFlow` and publishes the new
exchange id under that nonce (`publishReplayID`), and `Replay` returns it in
`ReplayResult.ExchangeID` (→ `identity.Response.ExchangeID`). This replaced
`LatestExchangeID(host, path, sinceTS)`, which guessed by host+path+second and could
bind the owner's exchange as the attacker's proof when probes shared a second.

## Goal

The role-aware attack engine: take a request captured as identity A, re-issue it
under identity B's session, diff the responses, and emit BOLA/BFLA/IDOR findings
into ARTEX's existing findings + evidence model. This is the "unleash ARTEX to
attack" half of the north star, and it is **deterministic** (the engine computes
breadth; the planner/model keeps semantic judgement — matching OpenProxy's ADR:
no model in the engine).

## Parts

**`authz/` package**
- `replay_compare{from:<seq|request>, as:[...]}` — issue one request once per
  identity (baseline first, + `anon`); diff each vs baseline. "Same response on a
  protected resource is itself a finding."
- `authz_matrix{as:[...], source: from_traffic|seqs|endpoints}` — scale
  `replay_compare` across an endpoint set; one cell `[status, len, body8, seq]`
  per (endpoint × identity).
- Deterministic structural flags: `same_on_protected`,
  `attacker_not_denied_vs_control`, `cross_principal_2xx`. Noise filters:
  static assets, anon-public, baseline-non-2xx, tiny bodies.
- `write:true` is confirm-gated and excludes auth/session/payment/DELETE/`/me/*`.
- Large sweeps run as a background task (reuse ARTEX's task runner).

## Reuses (native — no adapter)

- **Re-issue with swapped identity**: `traffic/replay.go` + `traffic/rewrite/`
  already substitute `Cookie`/`Authorization` on a request. The sealed send from
  P0 supplies identity B's parts.
- **Evidence = the proof pair**: `db/finding_traffic.go` already models
  `baseline` / `proof` / `verification` evidence roles with hashed req/resp — the
  BOLA proof pair writes straight in. Findings flow through
  `db/findings.go` → `finding_verification.go` (PoE) → `agent/retester.go`.

## Surface

Tools: `replay_compare`, `replay_send`, `replay_batch`, `authz_matrix`.
Planner playbook skill (adapt OpenProxy's `authz_check` prompt): register
identities → launch browser per role → `authz_matrix` on discovered surface →
verify → report, under existing budget/fencing/PoE rails.

## Acceptance

1. A known IDOR (A can read B's object) is flagged `cross_principal_2xx` with a
   baseline+proof evidence pair stored on the finding.
2. A properly-protected endpoint (B gets 403) is **not** flagged.
3. `same_on_protected` fires when A and B get identical protected responses.
4. Noise filters drop static/anon-public endpoints.
5. A finding emitted by the matrix passes `finding_verification` + retester and
   gets a PoE level ≥ the project gate.
