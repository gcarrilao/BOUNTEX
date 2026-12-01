# P4 — Application model, OPQL & endpoint-suggest

**Status:** MVP DONE (candidate mining) · OPQL + value-flow + JS mining deferred · **Depends on:** P3 · **Makes the sweep smart**

MVP shipped: package `appmodel/` (pure, tested) groups captured exchanges into
operations (method + path-template with `{id}/{uuid}/{hex}/{token}` placeholders)
and ranks the authz-worthy ones — id-bearing resources (IDOR/BOLA) and mutating
endpoints (BFLA), static assets dropped — each with a representative captured
request (`sample_seq`). Agent tool **`authz_candidates{host?, limit?}`**
(`agent/tools_appmodel.go`) reads `traffic.Search` and returns the ranked
shortlist, turning "run authz on everything" into a feed for
`authz_matrix{from_seq}`. Build/vet/test green.

**Deferred (P4 full):** OPQL query language, producer→consumer value-flow IDOR
leads, native JS-endpoint mining (lives in `skills/api-recon/scripts/` today),
and typed-param cardinality. The MVP covers the core "traffic → ranked authz
candidates" loop without them.

## Goal

Turn `authz_matrix` from brute over all captured endpoints into a targeted sweep
over the endpoints that actually *matter*, by building an application model from
captured traffic and mining likely-vulnerable candidates.

## Parts

**`appmodel/` package**
- **Operation model** — endpoints as `method + host + path-template`
  (`{n}`/`{uuid}`/`{hex}`/`{tok}`), with typed params (`uuid|jwt|hex|int`),
  cardinality, `id_bearing`, and `auth_state` (which identities were seen calling
  it). Built on ARTEX's existing `db/assets.go` endpoint store (already carries
  method/params/auth).
- **Value-flow links** producer→consumer = IDOR leads (an id returned here is
  accepted there).
- **OPQL** — a small query language over `op.*` fields, e.g.
  `op.mutating and op.has_id and not op.seen contains "viewer"` = BFLA leads →
  feeds `authz_matrix`.
- **`endpoint_suggest`** — rank likely-existing-but-unsent endpoints; fill
  placeholders with real captured ids; `format:authz` emits a ready
  identity-sweep set.
- **JS endpoint mining** — extract endpoints from code-split chunks / source
  maps (ARTEX already has skill scripts in `skills/api-recon/scripts/`; lift the
  deterministic core into the package).

## Surface

Tools: `app_model`, `app_model_query` (OPQL), `endpoint_suggest`,
`js_endpoints`, `js_fetch`, `traffic_map`, `opql_validate`.

## Acceptance

1. `app_model` groups captured traffic into operations with typed params and
   `auth_state` per identity.
2. An OPQL query returns BFLA candidates; feeding them to `authz_matrix` narrows
   the sweep vs the P3 brute baseline.
3. `endpoint_suggest format:authz` yields a candidate set with real ids filled.
4. Value-flow produces at least the obvious producer→consumer IDOR lead on a
   test app.
