-- pgvector-backed semantic embeddings for exploration nodes (Phase 1 of the
-- self-improvement roadmap). One row per embedded node — facts and intents
-- first — in a side table so the hot exploration_nodes table is not widened.
-- Used first for near-duplicate detection on node creation, and later for
-- value-of-information novelty and cross-task memory retrieval.
--
-- The embedding is produced by a local model (no target-derived text leaves the
-- host). Dimension is fixed to the active model (nomic-embed-text = 768); a
-- model change with a different dimension is a new migration.
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS node_embeddings (
    node_id        BIGINT PRIMARY KEY REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    kind           TEXT   NOT NULL,
    model          TEXT   NOT NULL,
    dim            INT    NOT NULL,
    text_hash      TEXT   NOT NULL,
    embedding      vector(768) NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_node_embeddings_expl ON node_embeddings (exploration_id);

-- HNSW index for cosine distance (vector <=> vector). Cheap to build on the
-- current small set and maintained online as rows are inserted.
CREATE INDEX IF NOT EXISTS idx_node_embeddings_hnsw
    ON node_embeddings USING hnsw (embedding vector_cosine_ops);
