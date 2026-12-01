# P0 — Identities & principals

**Status:** DONE (data + behaviour + agent tools, build/vet/test green; DB round-trip test skips without PG) · **Depends on:** — · **Unblocks:** P1, P2, P3

Implemented: `db/identities.go` (+migration 0024, `colIdentityParts` seal), package
`identity/` (`ExtractJWTClaim`, `JudgeAuthCheck`, `Service.Check`, `TrafficSender.SendAs`
scope-gated, `PartsFromHeads` from_seq), and agent tools `identity_set` / `identity_list`
/ `identity_check` / `identity_forget` wired into `WorkerTools()` + pentest, with a
`*traffic.Traffic` handle plumbed through `Worker.SetTraffic` and a `gateScope`
(`intercept.GateRenderedURL`) enforcing scope-only. Secrets masked to the model.

## Goal

Replace the flat `task_credentials` table (username/password only) with a
first-class **identity**: a sealed, role-bearing projection of a test account
that carries the *session material* used to act **as** that account, plus its
**principal** (de-facto role) and an optional **auth_check** liveness probe.

This is the foundation every later phase keys on
(`browser_launch{as}`, `authz_matrix{as:[...]}`, `identity_refresh`).

## Data model

Table `identities` (migration `0024_identities.sql` + `schema.sql`):

| column | type | notes |
|---|---|---|
| `id` | BIGSERIAL PK | |
| `task_id` | BIGINT FK→tasks | ON DELETE CASCADE |
| `name` | TEXT | the role handle: `owner`, `attacker`, `anon`, … |
| `host` | TEXT | `scheme://host[:port]` the identity is scoped to (a send as it never leaks cookies cross-origin) |
| `live` | BOOL | last known logged-in state (updated by `identity_check`) |
| `parts` | TEXT | **sealed** JSON `{cookie, bearer, headers{}}` — the secret material |
| `principal_kind` | TEXT | `'' \| jwt_claim \| probe` |
| `principal_key` | TEXT | decoded role/subject (the pin — guards against swapping accounts on refresh) |
| `auth_check` | TEXT | JSON `{url, status?, expr?}` for the liveness GET |
| `credential_id` | BIGINT FK→task_credentials | the account it was minted from (nullable) |
| `source` | TEXT | `user \| agent` |
| `note` | TEXT | free text |
| `last_seen` | TIMESTAMPTZ | last successful auth_check |
| `created_at`/`updated_at` | TIMESTAMPTZ | |
| UNIQUE | `(task_id, name)` | |

`parts` is sealed via a new `colIdentityParts` secret column. A built-in `anon`
identity (empty parts) is assumed by callers that pass no `as`.

## Repo API (`db/identities.go`)

- `UpsertIdentity(taskID, IdentityInput) (Identity, error)` — upsert on
  `(task_id, name)`; seals `parts`; normalizes/validates (name+host required).
- `Identities(taskID) ([]Identity, error)` — list, parts opened.
- `Identity(taskID, name) (Identity, error)` — one, `sql.ErrNoRows` if missing.
- `SetIdentityLive(taskID, name, live)` — updates `live` (+ `last_seen` when live).
- `DeleteIdentity(taskID, id)` — task-scoped delete.
- `*ExplorationStore` thin wrappers (mirrors `task_credentials.go`).

## Behaviour (`identity/` package — P0b, next)

Logic that needs the traffic send path (kept out of the `db` repo):
- **sealed send** — issue a request *as* an identity: inject only its
  `cookie`/`bearer`/`headers`, scope-checked, confirm-gated. Reuses
  `traffic/` send + `traffic/rewrite` header injection.
- **`identity_set from_seq`** — capture parts off an in-scope history row
  (Set-Cookie / Authorization) to mint an identity from a logged-in exchange.
- **principal** — `jwt_claim` (decode a JWT part, no signature check, nothing
  sent) or `probe` (one in-scope GET, read a JSON field) → `principal_key`.
- **`identity_check`** — one scope-guarded GET per `auth_check`; judge
  status/expr; `SetIdentityLive`.

## Agent/API surface

Tools (OpenProxy names): `identity_set`, `identity_list`, `identity_get`,
`identity_check`, `identity_forget`, `principal_set`, `principal_probe`.
HTTP routes under `server/` mirror them; secrets masked in API, sealed at rest,
revealed only on confirm.

## Acceptance

1. Migration applies; `schema.sql` fresh-create matches; existing
   `task_credentials` untouched.
2. Round-trip: upsert an identity with cookie+bearer+headers → list → parts
   decrypt identical; DB column `parts` is ciphertext (sealed-prefixed).
3. `(task_id, name)` upsert overwrites in place (no duplicate rows).
4. `DeleteIdentity` is task-scoped (cannot cross tasks).
5. `go build ./... && go vet ./...` green; repo unit test parallels
   `task_credentials` tests.

## Migration / coexistence

`task_credentials` stays (identities link back via `credential_id`); no data is
moved in P0. A later helper can mint an identity from a credential + a login
macro (P2). Nothing is dropped.
