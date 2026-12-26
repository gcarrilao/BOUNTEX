# Self-improvement roadmap

A living plan for making BOUNTEX hunt better over time: spend fewer tokens, drop
fewer leads, coordinate workers, and actually learn from past hunts. It is the
synthesis of four independent research passes (December 2026) over the live
system — each grounded in the code, in live MCP/DB data from real hunts, and in
the agent-memory / multi-agent literature on arXiv.

This document is the durable reference. Memory notes only point at it.

## Provenance

Four read-only research passes, each on one dimension:

| Pass | Dimension | Anchor data |
|---|---|---|
| 1 | Efficiency / token spend | the planner re-reading the whole board (hundreds of millions of tokens), the same hypothesis re-derived several times in one hunt |
| 2 | Hunt quality | the highest-node hunt (989 nodes); its strongest finding is a verified, proven account-takeover chain (poe_level 3) |
| 3 | Orchestration / worker comms | commit-only blackboard (LbMAS), single planner per task, no in-flight worker awareness |
| 4 | Memory / cross-task learning | the RSI lesson loop was built but dormant (0 rows); the graph is siloed per task |

## The merge thesis

The four dimensions do not need twenty separate features. They collapse into a
few **shared primitives** — build each once, it pays in all four dimensions:

| Primitive | Asked by | Unlocks |
|---|---|---|
| **A. Vector embeddings in Postgres (pgvector)** | efficiency E1 | semantic dedup; value-of-information novelty (E2); in-flight work registry (O1); cross-task / cross-program retrieval (memory M2/M3/M4) |
| **B. Planner-state digest + structured worker→planner deltas** | E6 = O2 | kills the whole-board re-read (the token sink) and is the orchestration comms fix in the same build |
| **C. Untried-alternative / escalation-lead nodes** | E4 = Q1 | planner stops re-deriving the frontier **and** no escalation lead is silently dropped |
| **D. Value-of-Information (VoI) priority** `novelty × hit_rate × impact_escalation ÷ cost` | E2 | the merge keystone: quality's impact-escalation becomes the ranker's top term |
| **E. Graded, propagating confidence** | E3 | chain-level severity (Q3) + input to a critic/verifier (O4) |

**One real tension:** adding more probes (Q2) and volunteer dispatch (O3) pulls
against fewer tokens. It is resolved by gating every dispatch on VoI — fire only
when `expected severity_gain × hit_rate > cost`.

## Phased plan

Ordered by impact / effort and by dependency. Each phase builds on the
primitives the earlier ones add.

| Phase | What | Status |
|---|---|---|
| **0** | Quick wins: findings_list projection fix; wake the RSI lesson loop; enable the concurrency cap | ✅ shipped |
| **1** | Primitive **A** — pgvector + a local embedder; first payoff = near-duplicate detection | ✅ shipped |
| **2** | Primitive **B** — planner-state digest + structured deltas (the biggest token win) | planned |
| **3** | **C + D** — untried-alternative nodes + VoI priority (quality × efficiency convergence keystone) | planned |
| **4** | **O1 + O3** — in-flight work registry + bounded volunteer dispatch (kills redundant parallel directions) | planned |
| **5** | **E + Q3 + O4** — propagating confidence, chain-level severity, a lightweight critic/verifier | planned |
| **6** | Memory layer **M2/M3/M4/M5 + Q5** — cross-task/program reuse, procedural skills from the auth recipes, typed priors, anti-forgetting consolidation, budget-aware depth checkpoint | planned |

---

## Phase 0 — quick wins (shipped)

Commit `841efe8` on `main`, deployed to the VPS 2026-12-25.

- **Q4 — findings_list projection fix.** The per-task findings path
  (`FindingMeta` / `FindingMetaByNodeID` → `findingDTOsForOwner`) dropped
  `poe_level` and `verification_status`, so `findings_list` and the task
  Findings tab reported `0` / `""` for every finding while `finding_get` showed
  the truth. Both fields now flow through the meta query into the DTO. Verified
  live.
- **M1 — woke the dormant RSI lesson loop.** `extractLessonsForTaskQ` only
  wrote a lesson for an operator-triaged (`confirmed`/`resolved`/`fixed`) or
  retested finding. With every finding sitting at `status=pending`, the
  `rsi_lessons` table stayed at 0 rows across 40 tasks. An **agent-verified**
  finding (`verification_status=verified` **or** `poe_level>=3`) now also counts
  as a positive disposition, so the agents' own bound-evidence verification
  feeds the lesson library; negative dispositions keep precedence. A manual
  backfill of task 27 wrote 18 positive lessons (0 → 18, with evidence),
  confirming the loop end to end. See [rsi-lessons.md](rsi-lessons.md).
- **Concurrency cap enabled.** The simultaneous-running-task cap
  (`task_concurrency_enabled` / `task_concurrency_limit`) was off by default,
  so N concurrent tasks meant N planners + 3N workers with no ceiling. Set to
  `5` tasks × `defaultWorkers=3` ≈ 15 concurrent workers. These are runtime
  settings, not code.

---

## Phase 1 — pgvector (shipped)

The keystone primitive. Everything semantic in later phases (dedup, VoI novelty,
in-flight registry, cross-task/program memory) reads the same embeddings.

### Decisions

- **Postgres image.** The stack runs stock `postgres:16-alpine`, which has no
  pgvector. Rather than switch to the Debian-based `pgvector/pgvector` image
  (which changes the data directory's locale provider musl→glibc), pgvector is
  compiled from source onto the same pinned alpine base (`Dockerfile.postgres`,
  `with_llvm=no`). The existing pgdata volume stays valid in place; a `pg_dump`
  backup is taken first regardless.
- **Embedder: local, not an external API.** Facts and findings carry target
  data (endpoints, PoCs). Sending that to a third-party embedding API would
  cross the project rule that target data never leaves the host. The embedder
  runs **locally** on the VPS in a localhost-only container. Ollama was tried
  first but embedded at ~6.7 s/call on the shared CPU; it was replaced with
  Hugging Face text-embeddings-inference serving `BAAI/bge-base-en-v1.5`
  (768-dim, ~0.15 s/call, 653 MB image). No target text leaves the box.

### Build (done)

1. Infra: pgvector compiled onto the pinned Postgres image; a local TEI embedder
   container, both bound to the internal docker network only.
2. Schema (migration 0028): a `node_embeddings` side table (`vector(768)`, HNSW
   cosine index) keyed by exploration node.
3. Code: a Go embedding client (`embed` package) over TEI; a global, best-effort
   loop that backfills and keeps up with `fact`/`intent` node embeddings and
   logs near-duplicates. Dedup is observe-only (`ARTEX_DEDUP_MODE=log`): nothing
   drops or mutates a node.
4. First payoff, verified: near-duplicate detection surfaced a hunt's triplicated
   fact (the same verdict recorded three times, cosine 0.97–0.99), the redundancy
   the efficiency pass flagged. The embedding backfill drains in the background.

---

## Phase 2 — worker token tuning (shipped)

Phase 2 was planned as the planner digest (B). Measuring a large prior hunt
first re-ordered the priority. Of total input tokens the **planner is ~26%**,
the **three workers ~71%**, and ~95% of all input is cheap cache-read. The
dominant cost is `window × turns × intents` re-read per worker turn — and two of
those factors sat at wasteful defaults:

- the worker **context/compaction window** was the unset 200K default (effective
  compaction threshold ~167K), and
- worker **max_turns was 0 (unlimited)** — an intent was bounded only by a
  20-minute wall clock, so some ran hundreds of turns.

What fills the window is accumulated transcript history, not any single large
payload: command/tool output is already capped (~30K chars) and spilled to disk,
and captured traffic is tightly clipped. So the lever is the window and the turn
count, not output caps.

### Changes (done — config-only, reversible)

- `agents.max_turns` for `worker`: 0 → **80** (DB; read live per worker build).
  Cuts the long-running intents and the expensive *fresh* tokens.
- `context_window_k`: 200 → **100** via an active LLM profile (`POST /api/llm`,
  reusing the env-configured key; hot-reloaded, no restart). Halves the
  re-read-per-turn — the largest *raw-volume* cut.

Both apply to task runs started after the change. Expected ~35–55% reduction in
worker input on the next hunt, to be validated by measurement. The planner
digest (B) and the structured worker→planner deltas (O2) remain worthwhile for
decision quality and are deferred to a later phase, not dropped.

Note: creating the LLM profile makes DB config take precedence over the
`ARTEX_LLM_*` env — manage the model via the UI/API (or delete the profile) from
here on.

## Phase 3 part C — lead nodes (shipped, flag-gated, off by default)

Grounding first established the key constraint: claiming is one SQL ordering
(`ReadyFrontier`: `ORDER BY priority DESC, id ASC`), and `priority` is a live,
planner-owned lever — so the VoI ranker (D) must *advise*, not overwrite, and is
deferred. Part C, the higher-certainty win, is built: today "not tested /
requires X / blocked by Y" lives only as prose in negative-result facts and
findings, is never auto-requeued, and scrolls out of the planner's windowed
views — so leads are silently dropped. C makes them first-class.

What shipped (behind `ARTEX_LEADS_ENABLED`, **off by default** → behaviour
byte-identical when unset):

- a new node `kind='lead'` (states open/consumed/dismissed), added to the
  `exploration_nodes` kind/state CHECKs (schema self-migrates at startup, same
  pattern as `digest`); `db.KindLead`; `ExplorationStore.AddLead`.
- a worker tool **`record_lead`** (summary + optional intent/parent/asset ids),
  linking the lead `derived_from` its origin intent/finding — only given to
  workers when the flag is on.
- open leads surfaced as a `leads` section in the planner's `graph_overview`
  every round (not windowed out).
- a planner/main tool **`resolve_lead`** (consumed | dismissed, scoped to
  `kind='lead'`) that closes the loop so the leads list stays focused on what is
  still open.
- a gated wrap-up nudge so a worker files blocked/untried paths at settlement.

**D (VoI priority)** is *advisory* only (signals the planner sees, never an
authoritative reorder of claiming), because the exploration/exploitation balance
lives in the planner's prose judgement, not a rankable column. Of its four terms
novelty (pgvector) has a ready source, impact (severity/poe) and cost (activity
tokens) are buildable, and hit_rate needs cross-task retrieval off the `yields`
edges that C now produces. Part D ships incrementally, starting with novelty
below.

## Phase 3 part D — VoI novelty advisory (shipped, flag-gated, off by default)

The first and highest-certainty VoI term: **novelty**, surfaced as advice so the
planner stops spawning or keeping redundant parallel directions (the recurring
"same area explored N times" waste). It is the term pgvector unlocks directly and
the one with no cold-start problem — it needs only the intents already in the
current task.

What shipped (behind `ARTEX_VOI_ENABLED`, **off by default** → `graph_overview`
byte-identical when unset):

- `ExplorationStore.IntentNovelty` — for every *embedded open* intent, one SQL
  query (a `LATERAL` nearest-neighbour join over `node_embeddings`) finds its
  single closest other intent in the task and returns `novelty = 1 − cosine
  similarity` (1.0 when it has no embedded peer yet); it also returns the task's
  own nearest-neighbour similarity baseline (population mean + sd over all its
  embedded intents). Read-only.
- the planner's `graph_overview` annotates each `open_intents` row with its
  `novelty`, and — when the nearest peer is a **task-adaptive outlier**
  (`sim ≥ max(0.95, mean + 2.5·sd)`) — a `likely_dup_of` / `dup_sim` pair naming
  the twin, plus a `voi_note` explaining the signal is advice only.
- **it never touches `ReadyFrontier` / `claimNext`.** Priority stays the sole
  authoritative claim lever; novelty only informs the planner's prose. Intents
  not embedded yet are simply left unannotated (best-effort, never a gate).

Calibration (measured, not guessed): a first cut used a fixed `cosine ≥ 0.90`
duplicate threshold. Checking it against a real 252-intent task showed that is
unusable — intent summaries share templated "serves goal #N: test &lt;host> for
&lt;class> from &lt;map>" language, so the *mean* nearest-neighbour similarity is
already ~0.90 and the per-task floor ranges ~0.80–0.93 across tasks. A fixed cut
flags ~54 % of intents in a templated task and nothing in a spread-out one.
Flagging relative to each task's own baseline (`mean + 2.5·sd`, floored at 0.95)
instead isolates the genuine near-duplicates: on that task it flags 7/252 (the
true duplicate cluster at 0.98–0.99) versus 136/252 at the fixed 0.90.

Still to come under D: the **hit_rate** term (fraction of the nearest *past*
intents — cross-task, via a neighbourhood search over `yields` edges — that
produced findings), **impact** (neighbour finding severity), and, only if a
per-intent cost signal is instrumented, a `÷ cost` term. An equal-priority
`voi_score` tiebreaker in `ReadyFrontier` is a possible later refinement, kept
out of this cut so the claim path stays untouched.

## Phases 4–6 — planned

Kept short here; each gets its own detail section when it starts.

- **Phase 4 — in-flight registry + volunteer dispatch (O1 + O3).** Workers tag
  the region they are claiming (by embedding), see peers in flight and suppress
  overlap; a finishing worker seeds one or two VoI-gated follow-ups without
  waiting a planner round.
- **Phase 5 — confidence + chain severity + critic (E + Q3 + O4).** Numeric
  confidence propagates along lineage; chained findings aggregate to one
  severity; a cheap adversarial critic runs before a commit or a closure.
- **Phase 6 — memory layer (M2/M3/M4/M5 + Q5).** Seed a new task with a
  retrieval-indexed digest of prior same-program tasks; distill the working auth
  recipes into named, retrievable procedural skills; populate the already-present
  category-scoped lesson channel with tech-stack priors that cue (never replace)
  raw evidence; promote durable facts before cold-graph folding; persist the best
  unproven lead before an intent exhausts its budget.

## Status log

| Date | Change |
|---|---|
| 2026-12-25 | Phase 0 shipped (`841efe8`); roadmap documented; Phase 1 started |
| 2026-12-25 | Phase 1 shipped: pgvector on Postgres, local TEI embedder (bge-base-en-v1.5), `node_embeddings` (migration 0028), embedding loop + observe-only near-duplicate detection (`ac0aa19`) |
| 2026-12-25 | Phase 2 re-targeted after measurement (workers ~71% vs planner ~26% of input, ~95% cache-read): worker `max_turns` 0→80 and `context_window_k` 200→100, both config-only/reversible on the live VPS. Planner digest deferred. |
| 2026-12-25 | Phase 3 part C shipped (flag-gated `ARTEX_LEADS_ENABLED`, off by default): `kind='lead'` nodes + `record_lead` worker tool + `leads` section in the planner overview + wrap-up nudge. VoI ranker (D) deferred to advisory-only. |
| 2026-12-25 | Phase 3 part C PoC (live, flag on): 2 workers emitted `lead` nodes within ~5 min, each linked `derived_from` its intent + fact; on the next planner round one was `consumed` (acted on) and one `dismissed` — full lifecycle confirmed. UI: `lead` kind rendered in the exploration graph. |
| 2026-12-26 | Phase 3 part D (novelty) shipped (flag-gated `ARTEX_VOI_ENABLED`, off by default): `IntentNovelty` (pgvector LATERAL nearest-intent) + advisory `novelty`/`likely_dup_of` annotations on the planner's `open_intents`, with `voi_note`. Claim path (`ReadyFrontier`) untouched. hit_rate/impact/cost terms still to come. |
| 2026-12-26 | Phase 3 part D calibrated after a quality check on a real 252-intent task: a fixed `cosine ≥ 0.90` dup threshold flagged 54 % (intent summaries share templated language → mean nn-sim ≈ 0.90, per-task floor 0.80–0.93). Replaced with a task-adaptive outlier cut (`max(0.95, mean + 2.5·sd)`): flags 7/252 (the true-dup cluster) vs 136/252 before. |
