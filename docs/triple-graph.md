# Triple graph: phased hunt (auth · recon · pentest) over one exploration graph — design

**Status:** in progress — S0 done, S1 contract shipped (phase attribute + phase-advance
next) · **Date:** 2026-12-20 · **Owner:** Francisco Carrilao ·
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

## On-launch phase sequencing (the scan entry point)

What "launch a scan" means concretely, and how `auth → recon → pentest` runs itself.

**One graph, a phase-advancing planner.** Launching a scan on a program seeds a
single `goal[phase=auth]` (plus the "bootstrap from traffic" instruction). The
planner gains one rule: each round it reads the readiness artifacts and, when one
greens, **emits the next phase's goals**, anchored to what the finished phase
produced. No external scheduler — phase advance is just another planner edge.

```
launch(program)
  └─ seed goal[phase=auth]
        AuthArtifact green      →  planner emits goal[phase=recon]    (anchored to the identity)
        DiscoveryArtifact green →  planner emits goal[phase=pentest]  (anchored to recon facts)
```

**Bootstrap = "traffic as base, else invent" — per phase.** Each phase prefers the
cheap evidence it already has and falls back to active work only when it must:

| Phase | Traffic present → base | No traffic → *invente roman invente* |
|---|---|---|
| **auth** | `identity_set{from_seq}` from a captured logged-in exchange; map legs from it | browse the login page + read JS; **if no session and no account, call `bounty-enroller` to mint a test-account**, then capture its session |
| **recon** | seed endpoints/operations from captured exchanges | active discovery — ffuf/wordlists + JS endpoint mining |
| **pentest** | replay captured authed exchanges across identities | drive the mapped operations with the established identity |

The auth fallback is the important one: its "else" branch is the **bounty-enroller**.
If nothing is captured and no identity exists, auth does not stall on a human — it
asks the enroller to create a test account, then records the resulting session as the
`AuthArtifact`. The loop closes itself: `enroller → session → AuthArtifact → recon →
pentest`. (The HITL/APK branch stays for programs the enroller cannot pass —
CAPTCHA/SMS — where the operator clears the login once; see the `app-context-layer.md`
north-star.)

**The asymmetry — not all gates are equal.**
- `auth → recon` is a **near-hard** gate for the *authenticated* surface: you cannot
  test what you cannot see logged in. *Anonymous* recon still runs in parallel from
  launch — auth only gates the authed view.
- `recon → pentest` is **soft**: a high-confidence, high-value endpoint (an auth leg
  like `refresh`/`resetPassword`, an obvious IDOR) jumps the queue and is pentested
  before recon "finishes"; `DiscoveryArtifact` green just lifts the down-weight on the
  bulk of pentest intents.

**Reuse is a read, not a re-run.** recon and pentest never re-discover auth. Before a
phase touches authed surface it calls `getCompleteAuthArtifact(host)` (already in
`agent/auth_gate.go`) and replays with that identity via `X-Bountex-Identity`. The
`AuthArtifact` is the contract between phases; discovering it once is the whole reason
auth is a phase.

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

- **S0 — prototype the auth brain in `bounty-enroller` (no ARTEX risk). ✅ DONE, then
  superseded.** `enroller/authbrain.py` proved the discovery → recipe → gate → verify
  pipeline on **live zapier** (located refresh, estimated TTL, emitted a recipe,
  verified by replay, discriminated a real liveness oracle from a false one). Its
  lesson: keep the *deterministic output + verifier*, but move **discovery into
  agents** — the deterministic regex heuristic is retired; agents read the JS and
  reason, only the `AuthArtifact` schema and the gate stay deterministic.
- **S1 — `AuthArtifact` contract + `record_auth` + `auth-recon` skill. ✅ SHIPPED &
  deployed** (branch `feat/auth-phase`): `agent/auth_gate.go` (6-check gate +
  `getCompleteAuthArtifact` reuse channel), `agent/auth_ledger.go` (`record_auth`,
  human-gated write), `skills/auth-recon/SKILL.md`. Validated on a real zapier task
  (14 legs, discriminating oracle, hitl refresh, 7-day TTL). **Remaining in S1:** the
  `phase` attribute on `goal` nodes, the **phase-advance planner rule** (emit the next
  phase's goals when a readiness artifact greens), and the **reuse call sites** that
  actually call `getCompleteAuthArtifact` from recon/pentest. No hard gating — soft
  prior only; measure queue reordering.
- **S2 — promote the detector + wire the feedback edge.** Land the JS detector as
  P4-JS, fire P2a reauth on the `pentest → auth` trigger, add the
  `auth-fact → pentest-candidate` edge.
- **S3 — P2b macro record/replay + scheduler.** Browser login macro (headful record
  with operator CAPTCHA/OTP tap, headless replay), session rules, under-TTL
  scheduling. Completes hands-off keep-alive.

## Next to add (backlog)

Ordered roughly by value/effort. The contract, the reuse block and the binding
auth gate are shipped; these close the loop.

1. **Auto-mint identity on capture ("record as `<name>`").** Today the extension
   only dumps traffic; identity minting lives inside the agent, so an operator must
   hunt the `from_seq` by hand. Instead: label a capture with an identity name, and
   on ingest BOUNTEX detects the session material (session cookie / bearer),
   **mints a program-level identity and runs `identity_check`** against the oracle —
   the capture *is* the auth bootstrap, zero seq-hunting. (Operator-requested.)
2. **Explicit per-goal `phase` tag** (recon/pentest), launcher-seeded, so those
   phases are gate-ready too. The auth phase already binds via `inferAuthPhase`;
   recon/pentest tagging lets the on-launch planner seed and advance them cleanly.
3. **Program-level shared context.** Identities and the `AuthArtifact` readable
   across tasks (today `getCompleteAuthArtifact` / `authPhaseBlock` read the task's
   own graph, so reuse is within one task). This is what makes capture→auth feed
   every later recon/pentest task of the program.
4. **`pentest → auth` feedback edge** (S2): on a 401 / `auth_check` flip mid-sweep,
   fire the reauth recipe; if it fails, reopen the `AuthArtifact`.
5. **`auth-fact → pentest-candidate` edge** (S2): the auth legs (login, refresh,
   reset, sso) auto-feed `authz_matrix` — the auth recon doubles as attack surface.
6. **APK / mobile HITL auth branch.** For programs whose web login is
   CAPTCHA/SMS/device-walled (the Sephora failure mode), capture the authenticated
   session from the **mobile app** instead: proxy an instrumented device / APK, the
   operator clears the login once on the phone, and BOUNTEX ingests the mobile
   session as the `AuthArtifact` (same contract, different capture source). The
   HITL/APK branch the north-star names, made concrete.
7. **P2b reauth macro + scheduler** (S3): browser login record/replay with
   under-TTL keep-alive, so sessions stay live hands-off.
8. **Windmill policy integration.** A Windmill module fetches the program's policy
   (scope, rules, exclusions) and feeds it to the hunt as context, so the agent
   reasons from the real in-scope boundary instead of a hand-written scope line.
   (Operator-requested; pairs with the context-driven goal — the policy is context,
   not a category list.)
9. **Segmented task types that reuse context and feed each other back.** Distinct
   task kinds (an auth/keep-alive task, a recon task, a pentest task) instead of one
   monolith, each **reusing** the program's shared context (#3: the `AuthArtifact`,
   established identities, recon facts) rather than re-deriving it, and **giving each
   other feedback** — a pentest task that hits a 401 nudges the auth task to refresh;
   an auth task that establishes a new surface seeds a recon task. Builds on #3 (the
   shared context is the medium) and pairs with the `pentest→auth` / `auth-fact→
   pentest-candidate` edges (S2). (Operator-requested.)
10. **Declarative auth-flow pattern library (cross-program priors) + shape dispatch.**
    Two layers of one idea. (a) *Shape dispatch:* the reauth executor dispatches on the
    recorded `AuthArtifact` shape — `refresh=http_replay` → replay keep-alive;
    `refresh=relogin,challenge=email_otp` → mailbox+`wait` relogin; `hitl_required` →
    operator/browser-macro; a recorded `signup_otp` flow → mint accounts — i.e. "use
    the AuthArtifact according to how it turned out" (behavior is data, not fixed code).
    (b) *Pattern library:* accumulate what auth recon learns across programs as
    declarative flow patterns (csrf double-submit/header, jwt-refresh, auth headers,
    login, email/SMS OTP, signup-OTP, oauth/pkce) that the agent matches observed
    traffic+JS against to RECOGNIZE a flow fast, then fills program params and VERIFIES
    against the live oracle. **Critical guardrail (same as context-over-categories): a
    pattern is a recognition accelerator, never ground truth — an unverified prior is a
    hypothesis the oracle must confirm.** Two tiers: the per-program `AuthArtifact`
    (verified instance, #3) and this cross-program layer, which **emerges** from
    accumulated artifacts (extract, don't hand-author). The `signup-OTP` pattern folds
    the enroller's account-minting into the same library (the "else invent" bootstrap
    branch). (Operator-requested.)

## Autonomous relogin & the `wait` primitive

**Root cause (task 35, the overnight run).** The hunt ran the full 8h but produced
only one low finding, because the authenticated cross-identity surface — where the
value is — went dark. The chain, from the logs:

1. A worker exercised `/api/logout` (legit — testing the logout leg), which revoked
   owner's session jti. Fine in principle: a dead session should be recoverable.
2. The agent **already had everything to recover it**: `mailbox_read` (IMAP) is in
   `WorkerTools()` for every phase, reading the Gmail that receives both the
   `+zapier@gmail.com` and the `@wearehackerone.com`-forwarded mail. It **discovered
   the relogin flow itself** and **read the emailed sign-in code** (`"4434 7109"`).
3. It failed on **cooldown timing only**: Zapier's login emails an 8–9 digit code with
   a `resend_available_in` / `sent_recently` cooldown. The agent submitted the code
   **8s after login** (before the cooldown) → rejected → never retried. Over the night
   owner/attacker sessions stayed dead → no two-identity authz testing.

So the fix is **not** a structured relogin recipe, not a new email tool, and **not**
forbidding `/api/logout` (that would cage the agent, against the context-driven
principle). The agent discovers and drives the relogin by itself. The one thing it
lacks is a way to **wait**.

**The gap.** There is no generic "pause N seconds" primitive. `wait_for_lease`
(tools.go) waits server-side, but only for a host's mutation lease — and its own doc
frames it as the alternative to "sleeping in Bash", because Bash `sleep` is discouraged
and the worker's Bash sandbox is intermittently unavailable (22 denied Bash calls that
night). So the agent had no clean way to honor a cooldown between two tool calls.

**The fix — one small, agent-driven primitive: `wait(seconds)`.** A server-side sleep
tool, sibling to `wait_for_lease`, bounded (e.g. default 60s, cap 300s). The agent —
which already assembles the relogin — simply spaces its own steps:

> trigger login → `wait(75)` → `mailbox_read` the code → submit once with the same
> cookie chain → verify the oracle → `record_auth`; on `429`/captcha, `wait` and
> back off within its own attempt budget.

Nothing about the relogin is hardcoded: the agent keeps deciding when to relogin, for
which identity, and how. We only hand it the missing primitive. Pairs with backlog #3
(program-level reuse, so relogin only fires on a genuinely dead session) and #7 (a
scheduler can call the same agent path to keep sessions warm under TTL).

### Reusable auth: recipe + deterministic executor + rebuild

Decided after the task-35 post-mortem. Determinism goes **per layer**: the LLM is weak
at mechanics/timing (where 35 broke), strong at reading a changed flow.

**The recipe — declarative data in the `AuthArtifact`, not a script.** Minimal, and
generic over challenge types so the agent can rebuild it:

```
challenge:   email_code | totp | sms | device_confirm | http_replay | oauth
login:       { method, url, body_template, csrf:{source_url,cookie,header}, cookie_chain }
code_source: { via: mailbox, subject_match, regex, mailbox_alias }   # email_code/sms
cooldown:    { field: resend_available_in|sent_recently, min_wait_s, max_attempts }
submit:      { method, url, field, reuse_cookie_chain: true }
oracle:      { url, authed_status, anon_status, identity_field }
verified: bool   hitl_required: bool
```

**The executor — an agent-invoked tool `identity_relogin(identity)`** (sibling to
`identity_refresh`; the agent decides *when*, the mechanics run *inside*):
1. trigger login (fresh CSRF from `csrf.source_url`);
2. `wait(cooldown.min_wait_s)` — honor the cooldown deterministically (the 35 bug);
3. fetch the code via `code_source` (`mailbox_read`, subject+regex);
4. submit with the **same cookie chain**;
5. on 429 / captcha → `wait` + bounded retry (`max_attempts`);
6. verify `oracle` (authed + anon control) → record/refresh the identity.
Returns the live identity or a **precise structured failure**.

**Rebuild on structural drift.** If a step fails structurally (login 404, csrf source
gone, challenge changed, oracle shape changed), the executor returns
`recipe_stale:{step, observed}`. The agent re-derives the recipe from fresh traffic/JS
(the auth-recon it already does), writes the new recipe to the `AuthArtifact`, and
retries. The recipe is **cache-and-refresh, never frozen** — self-healing.

**The risk to watch:** a too-rigid recipe schema becomes a frozen script in disguise
and blocks rebuild. Keep it declarative and the executor generic over `challenge`.

**Build order:** `wait(seconds)` first (the shared primitive) → `identity_relogin`
executor over the recipe → the `recipe_stale` rebuild path. Reuse (backlog #3) means it
only fires on a genuinely dead session.

## Non-goals

- No new evidence store, no new graph tables — `phase` is an attribute, handoffs
  are anchors, findings use the P3 model.
- No hard phase locks — phases are priority priors; **scope stays the only veto**.
- No new agent runtimes — phases are goals with a `phase` tag driven by the
  existing planner/worker/pentest kinds, not separate processes.
