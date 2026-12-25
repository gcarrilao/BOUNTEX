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
| **1** | Primitive **A** — pgvector + a local embedder; first payoff = near-duplicate detection on fact/hypothesis creation | 🚧 in progress |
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

## Phase 1 — pgvector (in progress)

The keystone primitive. Everything semantic in later phases (dedup, VoI novelty,
in-flight registry, cross-task/program memory) reads the same embeddings.

### Decisions

- **Postgres image.** The stack runs stock `postgres:16-alpine`, which has no
  pgvector. Switch to **`pgvector/pgvector:pg16`** and `CREATE EXTENSION vector`.
  The PG16 data directory is compatible across the base-image change; a
  `pg_dump` backup is taken first and the previous image is the rollback.
- **Embedder: local, not an external API.** Facts and findings carry target
  data (endpoints, PoCs). Sending that to a third-party embedding API would
  cross the project rule that target data never leaves the host. The embedder
  therefore runs **locally** on the VPS in its own localhost-only container
  (starting point: `nomic-embed-text`, 768-dim, ~280 MB; RAM headroom is
  ample). No target text leaves the box.

### Build

1. Infra: pgvector image swap (with backup) + a local embedder container, both
   bound to localhost.
2. Schema: a migration adding per-node embeddings (`vector(768)`) with an HNSW
   index, keyed by exploration node.
3. Code: a Go embedding client that calls the local embedder; embed `fact` and
   `hypothesis` nodes on write, plus a backfill for existing nodes.
4. First payoff: **near-duplicate detection** when a fact/hypothesis is created,
   validated against a hunt's known duplicate hypotheses (task 27). This proves
   the primitive end to end before later phases ride on it.

---

## Phases 2–6 — planned

Kept short here; each gets its own detail section when it starts.

- **Phase 2 — digest + deltas (B).** The planner reads a compact derived state
  and structured per-round worker deltas instead of the whole blackboard. The
  single biggest token reduction, and the orchestration communication fix in one
  build.
- **Phase 3 — alternative nodes + VoI (C + D).** The frontier becomes a scored
  queue; each finding's own "not tested / requires X" is parsed into an explicit
  escalation node and ranked by VoI, so chain-completion (quality) and
  frontier-dedup (efficiency) share one ranker.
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
