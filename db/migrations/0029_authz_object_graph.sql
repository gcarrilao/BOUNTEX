-- Persistent per-company authorization object-graph (self-improvement roadmap,
-- the "platform memory" backbone). A company is the program/platform; this graph
-- is the durable, compaction-proof crystallization of how its app authorizes
-- objects, so a hunt no longer re-derives it from scratch each run.
--
-- Three tables hold UNDERSTANDING (cheap, long-lived) and one holds COVERAGE:
--   authz_objects          the owned "nouns" (order, address, cart, loyalty)
--   authz_object_endpoints the "verbs" acting on an object by id
--   authz_ownership        concrete id-exemplars per identity (makes a test fireable)
--   authz_cells            the tested cross-identity cells (coverage + non-repeat guard)
--
-- confidence = 'observed' (seen in real traffic) vs 'inferred' (guessed from shape):
-- only observed edges may drive expensive cross-identity sweeps; inferred edges are
-- advisory, so a wrong guess never spawns a fleet of false test vectors.

-- The object types the app exposes that have an owner and an id handle.
CREATE TABLE IF NOT EXISTS authz_objects (
    id          BIGSERIAL PRIMARY KEY,
    company_id  BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    object_type TEXT NOT NULL,                        -- 'order','address','cart','loyalty_account'
    id_param    TEXT NOT NULL DEFAULT '',             -- field carrying the id: 'orderId'
    id_style    TEXT NOT NULL DEFAULT 'unknown'
                CHECK (id_style IN ('numeric','uuid','slug','signed','composite','unknown')),
    note        TEXT NOT NULL DEFAULT '',
    confidence  TEXT NOT NULL DEFAULT 'inferred' CHECK (confidence IN ('observed','inferred')),
    source      TEXT NOT NULL DEFAULT 'worker'  CHECK (source IN ('worker','planner','operator')),
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (company_id, object_type)
);
CREATE INDEX IF NOT EXISTS idx_authz_objects_company ON authz_objects(company_id);

-- The endpoints that read/mutate an object by id.
CREATE TABLE IF NOT EXISTS authz_object_endpoints (
    id            BIGSERIAL PRIMARY KEY,
    company_id    BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    object_id     BIGINT NOT NULL REFERENCES authz_objects(id) ON DELETE CASCADE,
    method        TEXT NOT NULL DEFAULT 'GET',
    path_template TEXT NOT NULL,                       -- '/api/orders/{id}'
    operation     TEXT NOT NULL DEFAULT 'read'
                  CHECK (operation IN ('read','write','delete','list','create')),
    asset_id      BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    confidence    TEXT NOT NULL DEFAULT 'inferred' CHECK (confidence IN ('observed','inferred')),
    note          TEXT NOT NULL DEFAULT '',
    source        TEXT NOT NULL DEFAULT 'worker' CHECK (source IN ('worker','planner','operator')),
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (company_id, object_id, method, path_template, operation)
);
CREATE INDEX IF NOT EXISTS idx_authz_object_endpoints_company ON authz_object_endpoints(company_id);
CREATE INDEX IF NOT EXISTS idx_authz_object_endpoints_object  ON authz_object_endpoints(object_id);

-- Concrete id-exemplars: which identity owns which object instance. The identity
-- is referenced by name (company_identities.name) so it survives per-task identity
-- churn; object_ref is the real id value to fire a cross-identity test with.
CREATE TABLE IF NOT EXISTS authz_ownership (
    id            BIGSERIAL PRIMARY KEY,
    company_id    BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    object_id     BIGINT NOT NULL REFERENCES authz_objects(id) ON DELETE CASCADE,
    identity_name TEXT NOT NULL,                       -- soft ref to company_identities.name
    object_ref    TEXT NOT NULL,                       -- the concrete id: '10234' or a uuid
    confidence    TEXT NOT NULL DEFAULT 'observed' CHECK (confidence IN ('observed','inferred')),
    note          TEXT NOT NULL DEFAULT '',
    source        TEXT NOT NULL DEFAULT 'worker' CHECK (source IN ('worker','planner','operator')),
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (company_id, object_id, identity_name, object_ref)
);
CREATE INDEX IF NOT EXISTS idx_authz_ownership_company ON authz_ownership(company_id);
CREATE INDEX IF NOT EXISTS idx_authz_ownership_object  ON authz_ownership(object_id);

-- The tested cross-identity cells: coverage ledger + non-repetition guard. One row
-- per (endpoint, actor, target object_ref) attempt. outcome 'exposed' = authz
-- broken (actor reached target's object); 'blocked' = properly denied.
CREATE TABLE IF NOT EXISTS authz_cells (
    id              BIGSERIAL PRIMARY KEY,
    company_id      BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    object_id       BIGINT NOT NULL REFERENCES authz_objects(id) ON DELETE CASCADE,
    endpoint_id     BIGINT NOT NULL REFERENCES authz_object_endpoints(id) ON DELETE CASCADE,
    actor_identity  TEXT NOT NULL,                     -- who performs the request
    target_ref      TEXT NOT NULL DEFAULT '',          -- the victim's object_ref
    target_identity TEXT NOT NULL DEFAULT '',          -- whose object (if known)
    outcome         TEXT NOT NULL
                    CHECK (outcome IN ('exposed','blocked','inconclusive','error')),
    task_id         BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    finding_id      BIGINT,                            -- set if it produced a finding
    evidence        TEXT NOT NULL DEFAULT '',          -- seq/traffic pointer
    note            TEXT NOT NULL DEFAULT '',
    tested_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (company_id, endpoint_id, actor_identity, target_ref)
);
CREATE INDEX IF NOT EXISTS idx_authz_cells_company  ON authz_cells(company_id);
CREATE INDEX IF NOT EXISTS idx_authz_cells_endpoint ON authz_cells(endpoint_id);
CREATE INDEX IF NOT EXISTS idx_authz_cells_outcome  ON authz_cells(company_id, outcome);
