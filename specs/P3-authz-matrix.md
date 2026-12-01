# P3 — Cross-identity replay & authz matrix

**Status:** DONE — detection + finding auto-write · **Depends on:** P0 · **Completes:** north-star MVP

Auto-write shipped: `authz_matrix{report:true}` records a finding per lead with the
baseline (owner) + proof (attacker) exchanges bound as evidence. The exchange ids
(which `traffic.Replay` does not return) are recovered with a new
`traffic.LatestExchangeID(host, path, sinceTS)` — captured per probe just after its
replay (bounded retry for the async proxy sink), matching host+path by ts order.
Findings record via the existing `FindingRecorder` (`db.RecordFindingInput` +
`TrafficRef` roles baseline/proof), unverified (engine detects, planner/retester
confirms); a lead whose ids can't be recovered is reported skipped, never written
without proof. Note: auto-report bypasses report_finding's dedup, so it is opt-in
(`report` defaults false).

Shipped: package `authz/` (pure, tested) — `Cell/Flags/Compare/Noisy` +
`Lead/Matrix` (deterministic, injectable `probe`); agent tool **`authz_matrix`**
(`agent/tools_authz.go`): reconstructs a captured request (stripping its own
Cookie/Authorization), probes it as the baseline + each attacker identity via
`identity.TrafficSender.SendAs`, runs `authz.Matrix`, returns flagged leads
(`cross_principal_2xx` / `same_on_protected`) for the planner to confirm and
record with the existing `report_finding`. Registered in WorkerTools + pentest.

**Finding auto-write with baseline/proof evidence — deferred.** The findings
evidence path (`evidence.Store.Record` / `db.RecordFindingTx` + `TrafficRef`
roles baseline/proof) requires a **live capture exchange id**, but `traffic.Replay`
returns no id. So auto-binding needs to recover each replay's exchange id by
host+path+ts correlation (pattern: `traffic.LatestProbeResponse`,
traffic/evidence.go:150) — a follow-up. For now the planner reports leads via
`report_finding`, pulling the recorded replays with `history_search`. Flow is
ADR-aligned: engine detects breadth, model confirms + records.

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
