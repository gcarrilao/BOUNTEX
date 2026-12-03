# Application-context layer — specs

Native Go port of OpenProxy's `op-ops` identity/session/authz layer into ARTEX,
so ARTEX stays a self-contained product. Design rationale and the
module→package mapping live in [`docs/app-context-layer.md`](../docs/app-context-layer.md);
OpenProxy is the behavioural oracle only (no Rust dependency).

## North-star UX

> Create N accounts, each a different role, each with its own live browser
> session/cookie-jar; then unleash the planner to attack role-aware (replay
> account A's request as B, diff, emit BOLA/BFLA findings) — operator steps in
> only once per account to clear a login/CAPTCHA.

## Phases (build order)

| Phase | Spec | Delivers | Depends on |
|---|---|---|---|
| **P0** | [`P0-identities.md`](P0-identities.md) | first-class identities + principals (sealed, role-bearing) | — |
| **P1** | [`P1-multi-context-browser.md`](P1-multi-context-browser.md) | one live browser context per identity, concurrent | P0 |
| **P2** | [`P2-sessions-and-macros.md`](P2-sessions-and-macros.md) | per-identity session validity + login macros (keep-alive) | P0, P1 |
| **P3** | [`P3-authz-matrix.md`](P3-authz-matrix.md) | cross-identity replay + authz_matrix measurements (worker judges) | P0 |
| **P4** | [`P4-appmodel.md`](P4-appmodel.md) | app model + OPQL + endpoint_suggest (smart candidates) | P3 |

**MVP of the north-star UX is complete at the end of P3.** P5 (OOB, scheduled
watch, native checks/detectors parity) is deferred and unscheduled.

## Guiding principle — additive, never limiting

Identities/principals are affordances the planner opts into to reach **more**
(role-aware replay, per-role browsers, authz sweeps), never a gate that narrows
what it may try. Absent identities, ARTEX acts as today. The only hard boundary
stays **scope**; an identity never constrains action within scope. See
[`docs/app-context-layer.md`](../docs/app-context-layer.md#design-principle-additive-never-limiting).

## Conventions

- DB: a numbered migration `db/migrations/NNNN_slug.sql` **and** the idempotent
  `db/schema.sql`; repos in package `db` as methods on `*DB` + thin
  `*ExplorationStore` wrappers (template: `db/task_credentials.go`).
- Secrets: seal at rest via `sealSecret`/`openSecret` with a `secretColumn`
  (`db/secrets.go`); never surface to the model except a confirm-gated reveal.
- Agent tools keep OpenProxy's names (`identity_set`, `browser_launch`,
  `identity_refresh`, `authz_matrix`, …) for operator familiarity.
- Scope stays the hard boundary (`intercept/target_gate.go`); sends stay
  confirm-gated.
