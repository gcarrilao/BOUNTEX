-- Application-context layer P0: identities (see docs/app-context-layer.md,
-- specs/P0-identities.md).
--
-- A role-bearing, sealed projection of a test account: the session material
-- (cookie / bearer / extra headers) used to act AS this account, plus its
-- principal (de-facto role) and an optional auth_check liveness probe.
-- Supersedes flat task_credentials for role-aware work; the credential it was
-- minted from is linked via credential_id. task_credentials is NOT dropped.
--
-- `parts` is sealed at rest (db/secrets.go, colIdentityParts); it is JSON
-- {cookie, bearer, headers}. `auth_check` is plain JSON {url, status?, expr?}.
CREATE TABLE IF NOT EXISTS identities (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    host           TEXT NOT NULL,
    live           BOOLEAN NOT NULL DEFAULT TRUE,
    parts          TEXT NOT NULL DEFAULT '',
    principal_kind TEXT NOT NULL DEFAULT '' CHECK (principal_kind IN ('', 'jwt_claim', 'probe')),
    principal_key  TEXT NOT NULL DEFAULT '',
    auth_check     TEXT NOT NULL DEFAULT '',
    credential_id  BIGINT REFERENCES task_credentials(id) ON DELETE SET NULL,
    source         TEXT NOT NULL DEFAULT 'user' CHECK (source IN ('user', 'agent')),
    note           TEXT NOT NULL DEFAULT '',
    last_seen      TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, name)
);

CREATE INDEX IF NOT EXISTS idx_identities_task ON identities(task_id);
