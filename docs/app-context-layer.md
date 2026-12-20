# Application-context layer (identities · sessions · macros · authz) — design

**Status:** proposed · **Date:** 2026-12-01 · **Owner:** TBD

## Why

ARTEX has a mature *body* (capture, scope, exploration-graph planner, finding
verification/PoE, a persistent operator-observable browser, `spawn_task`
orchestration) but **no application-context identity layer**: identities are a
flat per-task credential table with no role, there is one single-profile shared
Chromium, there are no login macros, no per-identity session/cookie lifecycle,
and the authz (BOLA/BFLA/IDOR) story is skill prose that outsources to Burp
Autorize. That is precisely the layer that makes **authenticated, role-aware,
bug-bounty testing** work.

OpenProxy (Rust, `op-ops`, 111 MCP tools) already solves this end-to-end and is
the **design oracle** for this work. Decision: **ARTEX stays a self-contained Go
product** — we port the *design* natively onto ARTEX's existing substrate, we do
**not** take a Rust dependency. OpenProxy remains a separate reference tool.

## North-star UX (the thing we are building toward)

> Create N accounts, each with a different role, each with its own live browser
> session/cookie-jar; then unleash ARTEX to attack role-aware (replay account
> A's request as B, diff, emit BOLA/BFLA findings) — all driven by the planner,
> with the operator only stepping in once per account to clear a login/CAPTCHA.

### Design principle: additive, never limiting

Identities, principals and session material are **affordances the planner opts
into to reach MORE** — role-aware replay, a browser per role, authz sweeps — not
a gate that narrows what it may try. Concretely:

- Absent identities, ARTEX behaves exactly as today (anon / default); nothing is
  blocked for lack of an identity.
- Sending *as* an identity is an option the planner chooses, never a mandatory
  wrapper on every request. Raw/creative exploration stays available.
- The **only** hard boundary is scope (authorized-target safety). An identity
  never further constrains action *within* scope.
- `pin_principal` guards **refresh** (don't silently log into the wrong
  account), never attacks. A principal mismatch is a lead, not a veto.

This is the lesson from OpenProxy's scope being "too breaking": we keep the
safety boundary, drop the creativity tax.

Ease-of-use is a first-class requirement, copied from OpenProxy's traits:
- **Sealed secrets** — identity cookies/bearers never echoed to the model
  (reuse `db/secrets.go` AES-256-GCM); reveal is confirm-gated and logged.
- **One high-level call per capability** exposed to the agent + HTTP API
  (keep OpenProxy's tool *names* for familiarity: `identity_set`,
  `browser_launch{as}`, `identity_refresh`, `authz_matrix`, …).
- **Capture segmented by identity** — `history{as:"<role>"}` everywhere.
- **Scope stays the hard boundary** (reuse `intercept/target_gate.go`); sends
  are confirm-gated as today.
- Ship the playbooks as skills/prompts (OpenProxy's `authz_check`/`onboarding`).

## Module mapping: `op-ops` (Rust) → ARTEX packages (Go)

| OpenProxy module | New/changed ARTEX package | Reuses (already in ARTEX) |
|---|---|---|
| `identities/` + `principal.rs` + `repos/{identities,principal}.rs` | **`identity/`** (new): `Identity{name,host,live,parts,principal,auth_check}`, sealed sends; `authcheck`, `refresh`, passive `watch`; `Principal` via `jwt_claim`/`probe` | `db/secrets.go` (seal), `db/task_credentials.go` (migrate), `traffic/` (send) |
| `session/` + `repos/{cookies,session_rules}.rs` | **`session/`** (new): per-identity cookie jar, `validity` probe, ordered session rules, re-auth via macro | `traffic/rewrite/` (inject Cookie/Auth header), `traffic/replay.go` |
| `macros/` + `repos/macros.rs` | **`macro/`** (new): HTTP-replay macros + browser login macros (record headful incl. operator actions / replay headless), `provide_input` for OTP | **`server/sharedbrowser*`** (record/drive), `db/secrets.go` (`id.part` refs) |
| `browser/` + `op-browser-spawn` | **extend `server/sharedbrowser*`** → multi-context (see below) | existing CDP `Target.*` layer, `extension/`, operator takeover |
| `authz/` (spec 037) + `replay/` (spec 006) | **`authz/`** (new): `replay_compare` across identities + structural flags (`same_on_protected`, `cross_principal_2xx`, `attacker_not_denied`), `authz_matrix` sweep → findings | **`db/finding_traffic.go`** baseline/proof/verification roles (native home for the proof pair — **no adapter needed**), `traffic/replay.go` |
| `app_model.rs` + `outline` + `suggest/` + `detectors/js.rs` + `repos/js_endpoints.rs` | **`appmodel/`** (new): operation model w/ typed params + value-flow IDOR leads, OPQL query, `endpoint_suggest`, JS-endpoint mining | **`db/assets.go`** (endpoints already carry method/params/auth), `agent/scan_ingest.go` |
| `op-oob` + `op-ops/oob/` | **`oob/`** (new, deferred) — interactsh-style callback server | — (net-new) |

Capture, decoder, scope, scanner-orchestration, findings/verification, planner
and `spawn_task` are **already in ARTEX** — we do **not** port OpenProxy's
`op-proxy`/`op-decoder`/`op-scope`/`op-store`.

## The centerpiece: multi-context browser (identity ⇄ browser session)

Today `server/sharedbrowser.go` has a single `profileScope` string and
**restarts the whole Chromium when the scope changes** (`Ensure()` →
`stopLocked()` + relaunch); an `sbLease` (90s) serializes one holder. So account
A and B can never be live at once — the blocker for the north-star UX.

ARTEX's CDP layer **already speaks the raw `Target.*` domain**
(`Target.setDiscoverTargets`, `attachToTarget{flatten}`, `createTarget`,
`closeTarget` — `server/sharedbrowser.go:444,699,1004,1023`). So the fix is an
**extension, not a rewrite**:

1. Keep **one** Chromium. Per identity, call
   `Target.createBrowserContext{ proxyServer, proxyBypassList }` → a
   `browserContextId` = an **isolated cookie jar** routed through that
   identity's **own tagged upstream** (the native equivalent of OpenProxy's
   per-identity loopback listener + `history_search{as}`).
2. Open the identity's tab with `Target.createTarget{ url, browserContextId }`;
   attach with `attachToTarget{flatten}` (already done) and keep per-context
   `sessionId` routing.
3. `browser_launch{as:"<role>"}` = get-or-create the context for that identity,
   seed its cookies from the sealed identity snapshot (`restore_identity`), tag
   all its capture rows with the identity. Operator takeover (CAPTCHA/OTP) stays
   exactly as today, now per-context.
4. Replace the single-holder lease with a per-context lease so N role sessions
   run concurrently; the web UI screencast picks which context to view.

This preserves ARTEX's unique strength (operator-observable live browser) **and**
gains OpenProxy's per-identity isolation.

## Evidence (why native beats federation here)

A cross-account finding's proof is a **pair**: baseline (owner's response) +
proof (attacker's response to the same request). ARTEX's
`db/finding_traffic.go` already models exactly these evidence roles
(`baseline/proof/verification/supporting`, hashed req/resp). So `authz/` writes
the BOLA proof pair straight into the existing findings + verification + PoE
machinery (`db/finding_verification.go`, `agent/retester.go`,
`report/quality.go`) — **one evidence model, no seq-adapter**, which is the main
thing federation would have cost us.

## Build order (delivers the priority first)

- **P0 — `identity/` + principal.** First-class identity entity (migrate flat
  `task_credentials`), sealed sends, `jwt_claim`/`probe` principal, `auth_check`.
  *Foundation; unblocks everything.*
- **P1 — multi-context browser.** `Target.createBrowserContext` per identity +
  per-context lease + `browser_launch{as}`. *Delivers "N accounts with
  associated browsers" — the visible half of the north star.*
- **P2 — `session/` + `macro/`.** Per-identity cookie jar + validity probe;
  record login macro (headful, operator actions captured) and replay headless
  for `identity_refresh`; `provide_input` for OTP. *Keeps the role sessions
  alive hands-off.*
- **P3 — `authz/`.** `replay_compare` across identities + structural flags +
  `authz_matrix` sweep → findings in the existing evidence model. *Delivers
  "unleash ARTEX to attack role-aware" — the other half.*  **← MVP of the
  north-star UX is complete at the end of P3.**
- **P4 — `appmodel/`.** Operation model + value-flow IDOR leads + OPQL +
  `endpoint_suggest` to *feed candidates* into `authz_matrix`. *Makes the sweep
  smart instead of brute.*
- **P5 (later) — parity extras.** `oob/` (net-new), scheduled `watch`-style
  re-auth + sweep, native checks/detectors parity. *Deferred; not needed for
  the core bounty loop.*

## Phased orchestration (the triple graph)

This doc designs the **engines** (identity · session · macro · appmodel · authz).
Sequencing them into a staged `auth → recon → pentest` hunt that hands structured
context between phases through the exploration graph is designed separately in
[`triple-graph.md`](triple-graph.md): a `phase` attribute on goals, `AuthArtifact`
/ `DiscoveryArtifact` readiness gates as *soft* priority priors (additive, never
limiting — scope stays the only veto), anchored cross-phase handoffs, and a
`pentest → auth` reauth feedback edge.

## Wiring into the agent (so the planner can drive it)

Expose P0–P3 as ARTEX agent tools (same names as OpenProxy) + HTTP API routes +
optional `artex <noun> <verb>` CLI verbs, and add a skill/prompt that teaches
the planner the multi-role playbook (adapt OpenProxy's `authz_check` /
`onboarding` prompts). The planner then does: register identities → launch a
browser per role → run `authz_matrix` on the discovered surface → verify →
report, under the existing budget/fencing/PoE rails.

## Transition / de-risking (optional)

ARTEX is already an MCP client (`mcphttp/`). To validate the UX and use OpenProxy
as a behavioural oracle *while* the native layer is built, ARTEX can temporarily
point at OpenProxy over MCP and compare native-vs-reference outputs per phase.
This is a test harness, not a runtime dependency; the shipped product is pure Go.

## Explicit non-goals

- No Rust dependency, no second capture engine, no second evidence store.
- Not porting OpenProxy's `op-proxy`/`op-decoder`/`op-scope`/`op-store` —
  ARTEX's `traffic/`, `encoding.go`, `intercept/`, `db/` already cover those.
- No first-class RBAC/role-hierarchy engine — "role" is the principal (JWT
  claim / probe field) + which identity you sweep as, same as OpenProxy
  (semantic judgement stays with the planner/model).
