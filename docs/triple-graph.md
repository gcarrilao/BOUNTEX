# Triple graph: phased hunt (auth · recon · pentest) over one exploration graph — design

**Status:** proposed · **Date:** 2026-12-20 · **Owner:** TBD ·
**Builds on:** [`app-context-layer.md`](app-context-layer.md), `specs/P0-identities.md`,
`specs/P2-sessions-and-macros.md`, `specs/P3-authz-matrix.md`, `specs/P4-appmodel.md`

## Why this doc exists

`app-context-layer.md` designed the **engines**; most are now shipped:

| Hunt phase | Engine | Spec | Status |
|---|---|---|---|
| **AUTH / REAUTH** | `identity/` + multi-context browser + `session/` (headless re-login) | P0, P1, P2a | **DONE** |
| ↳ *reauth recipe / keep-alive* | `macro/` (browser login record/replay, session rules, scheduling) | P2b | **deferred** |
| **RECON (no attacks)** | `appmodel/` candidate mining + `DiscoveryArtifact` gate | P4 MVP, `agent/discovery_gate.go` | **DONE (mining MVP)** |
| ↳ *endpoint & session-machinery mining in JS* | `detectors/js.rs` → Go JS miner | P4 deferred | **deferred** |
| **PENTEST** | `authz/` (`authz_matrix`, replay_compare → findings) | P3 | **DONE** |

So we are **not** building three new agents from scratch. What is missing is the
**orchestration that sequences the engines** — a staged `auth → recon → pentest`
pipeline where each phase hands structured context to the next through the
exploration graph — plus the two deferred *intelligence* pieces the hunt needs to
run hands-off (P2b reauth macro, P4 JS session-machinery mining).

Today there is **no `phase` attribute on graph nodes** (`goal/intent/fact/finding`
are phase-blind; the only "phase" in the code is the SDK execution/wrap-up phase).
That attribute, its gates, and the cross-phase edges are the whole of this design.

## The design tension (resolve this first)

`app-context-layer.md` states a hard principle: **"additive, never limiting —
identities are affordances the planner opts into, never a gate … the only hard
boundary is scope."** A phased pipeline with `auth → recon → pentest` gates is, on
its face, *limiting* — exactly the "creativity tax" that doc rejects as
OpenProxy's "too breaking" lesson.

**Resolution: phases are soft gates — readiness signals, not locks.**

- The planner may still try anything in scope at any time. Phase never vetoes a send.
- A phase gate is a **priority prior**, not a wall: unmet gate ⇒ the phase's own
  intents are *down-weighted*, the prerequisite phase's intents *up-weighted*. It
  reorders the queue; it does not close it.
- The gate is a **readiness artifact** (below), the same mechanism `DiscoveryArtifact`
  already uses to say "recon is exhausted, exploitation may begin" — we generalize
  that one existing idea to three phases instead of hard-coding a second one.
- **Scope stays the only hard boundary.** `pin_principal` still guards *refresh*
  only (don't log into the wrong account), never attacks.

This keeps additive-never-limiting intact while giving the staged structure.

## Layout: one graph, a phase attribute, anchored handoffs

One **program-level** exploration graph (not three graphs). Add:

1. **`phase` attribute on `goal` nodes** — `auth | recon | pentest`. It propagates
   to the `intent`/`fact`/`finding` nodes anchored under that goal, partitioning
   the existing graph into three layers without new tables.

2. **Handoff = anchors, not copies.** Reuse `exploration_anchors` (node→asset /
   node→node; "parents are anchors, not members"):
   - `recon` intents anchor to the **identity** the `auth` phase established.
   - `pentest` intents anchor to the **facts** (endpoints/operations) the `recon`
     phase emitted.
   Context flows by reference through anchors; nothing is duplicated.

3. **Shared program context.** Identity (P0, sealed), appmodel (P4), and macros
   (P2b) live at **program** level and are read by every task/phase — the sharing
   ARTEX already does for the program session. The three phases are views over one
   shared app-context, not three private worlds.

4. **Phase gates = readiness artifacts** (mirror `DiscoveryArtifact`):
   - **`AuthArtifact`** (new) — `auth → recon` readiness. Green when: a live
     identity exists (`identity_check` passes its `auth_check`), the **refresh
     mechanism is located** (in traffic *and* in JS), a **TTL is estimated**, and a
     **reauth recipe verifies** (replay → `auth_check` green again). This is the
     user-requested "find the refresh, estimate how long it lasts, emit a reauth
     script" formalized as a gate.
   - **`DiscoveryArtifact`** (exists, `agent/discovery_gate.go`) — `recon → pentest`
     readiness. Its five mandatory checks already include
     `static_docs_js_reviewed` — JS review is *already* enforced before attacks.
   - Pentest emits `finding` nodes through the existing P3 evidence model
     (`db/finding_traffic.go` baseline/proof/verification). No new evidence store.

```
         ┌──────── SHARED PROGRAM CONTEXT — identity (P0) · appmodel (P4) · macros (P2b) ────────┐
         │                                                                                        │
 AUTH ───┤ goal[phase=auth]  ──AuthArtifact──▶  RECON  ──DiscoveryArtifact──▶  PENTEST            │
 P0/P1/  │   establish+keep        (soft)      goal[phase=recon]    (soft)     goal[phase=pentest] │
 P2a/b   │   alive                             map ops, no attacks            authz_matrix→finding │
         │        ▲                                                                   │            │
         │        └──────── feedback: 401 / expiry / dead macro → reauth or re-discover ──────────┘
         └────────────────────────────────────────────────────────────────────────────────────────┘
       (soft gate = priority prior, never a veto · scope is the only hard boundary)
```

## What I would add (beyond a linear pipeline)

1. **Feedback edge `pentest → auth` (the loop that makes it hands-off).** P2a can
   re-login headless, but nothing fires it mid-hunt. Add a trigger: on `401` /
   `auth_check` flip / dead session during a sweep, pause the pentest intent, run
   the reauth macro, resume. If the macro itself fails (rotation changed), bounce
   to `auth` to **re-discover** (reopen the `AuthArtifact`). This is exactly the
   Sephora failure mode — session died, nothing resurrected it.

2. **Auth surface *is* attack surface.** The endpoints the auth phase discovers —
   `login`, `token`, **`refresh`**, `csrf`, `sso`, **`resetPassword`**,
   **`generateToken`** (all literally present in the Sephora corpus) — are premium
   pentest targets (auth bypass, token leakage, account-takeover IDOR). Add a
   cross-phase edge `auth-fact → pentest-candidate` so the auth recon *also* feeds
   `authz_matrix`. Double value for one capture.

3. **A JS "session-machinery" detector (specializes P4 JS mining).** P4's deferred
   JS miner finds *endpoints*; we need one tuned to the **session lifecycle**: where
   the client refreshes, the token TTL / `exp`, what rotates, where it is stored
   (cookie vs `localStorage` vs memory). Its output is the evidence the
   `AuthArtifact` TTL/refresh checks consume. This is the user's "search the JS and
   code for where it refreshes the session and how long it lasts" as a concrete
   detector.

4. **Session economy / anti-429 cadence.** The reauth scheduler must fire *under*
   the estimated TTL and respect rate limits (the 429 thread: anti-abuse keyed on
   session/cookie, sometimes IP). Reuse the per-identity **tagged upstream** (P1
   `createBrowserContext{proxyServer}`) so IP-bound tokens (`cf_clearance`) stay
   stable, and treat "re-login" as a scarce, budgeted action — not a retry loop.

## Sephora as the worked example (honestly)

- ✅ **Great RECON + "auth = attack surface" corpus.** 2152+578 exchanges, the auth
  surface already mapped (`login`, `lookup`, `verifyOTP`, `register`,
  `validateUser`, `authenticationMethods`, `generateToken`, `resetPassword`).
  Ideal to design/test `appmodel/` and addition #2.
- ⚠️ **A hard-AUTH example, not a clean-refresh one.** No successful login was ever
  captured; re-login is 429-walled; the ingested identity's cookies went stale
  (jwt/refresh → 401). That is *not* a defect of the design — it is precisely the
  case that justifies the **feedback edge (#1)** and the **operator-in-the-loop**
  the north-star already names ("operator steps in once per account to clear a
  login/CAPTCHA" → the APK/HITL branch of the auth phase). Sephora validates *why*
  P2b + the loop exist; it is not a demo of effortless reauth.

## Build order (zero-risk first, nothing destabilized)

- **S0 — prototype the auth brain in `bounty-enroller` (no ARTEX risk).** On a real
  captured HAR, prototype the **JS session-machinery detector + reauth-recipe
  emitter**: read JS+traffic → locate refresh, estimate TTL, emit a declarative
  recipe → verify by replay against `auth_check`. Proves addition #3 and the
  `AuthArtifact` core before touching the orchestrator.
- **S1 — graph `phase` + `AuthArtifact` (ARTEX branch).** Add the `phase` attribute
  and the `AuthArtifact` readiness gate as a *soft* prior (reuse the
  `DiscoveryArtifact` pattern). No hard gating; measure queue reordering only.
- **S2 — promote the detector + wire the feedback edge.** Land the JS detector as
  P4-JS, fire P2a reauth on the `pentest → auth` trigger, add the
  `auth-fact → pentest-candidate` edge.
- **S3 — P2b macro record/replay + scheduler.** Browser login macro (headful record
  with operator CAPTCHA/OTP tap, headless replay), session rules, under-TTL
  scheduling. Completes hands-off keep-alive.

## Non-goals

- No new evidence store, no new graph tables — `phase` is an attribute, handoffs
  are anchors, findings use the P3 model.
- No hard phase locks — phases are priority priors; **scope stays the only veto**.
- No new agent runtimes — phases are goals with a `phase` tag driven by the
  existing planner/worker/pentest kinds, not separate processes.
