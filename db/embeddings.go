package db

import (
	"strconv"
	"strings"
)

// vectorLiteral formats a vector as pgvector's text input form "[v1,v2,...]".
func vectorLiteral(v []float32) string {
	var b strings.Builder
	b.Grow(len(v)*8 + 2)
	b.WriteByte('[')
	for i, x := range v {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(float64(x), 'f', -1, 32))
	}
	b.WriteByte(']')
	return b.String()
}

// UpsertNodeEmbedding stores (or replaces) one exploration node's embedding.
func (d *DB) UpsertNodeEmbedding(nodeID, explID int64, kind, model, textHash string, vec []float32) error {
	_, err := d.Exec(`
INSERT INTO node_embeddings(node_id, exploration_id, kind, model, dim, text_hash, embedding)
VALUES ($1, $2, $3, $4, $5, $6, $7::vector)
ON CONFLICT (node_id) DO UPDATE SET
	exploration_id = EXCLUDED.exploration_id,
	kind           = EXCLUDED.kind,
	model          = EXCLUDED.model,
	dim            = EXCLUDED.dim,
	text_hash      = EXCLUDED.text_hash,
	embedding      = EXCLUDED.embedding,
	created_at     = now()`,
		nodeID, explID, kind, model, len(vec), textHash, vectorLiteral(vec))
	return err
}

// NodeToEmbed is a fact/intent node whose semantic text still needs embedding.
type NodeToEmbed struct {
	NodeID int64
	ExplID int64
	Kind   string
	Text   string
}

// nodeTextExpr is the payload text used as a node's semantic content: the fact
// summary, else an intent's text/title. Kept in one place so the backfill query
// and the needing-embedding filter agree.
const nodeTextExpr = `COALESCE(NULLIF(n.payload->>'summary',''), NULLIF(n.payload->>'text',''), NULLIF(n.payload->>'title',''), '')`

// ListNodesNeedingEmbedding returns up to limit fact/intent nodes, newest first,
// that have non-empty text and no embedding yet, across all explorations.
func (d *DB) ListNodesNeedingEmbedding(limit int) ([]NodeToEmbed, error) {
	rows, err := d.Query(`
SELECT n.id, n.exploration_id, n.kind, `+nodeTextExpr+`
FROM exploration_nodes n
LEFT JOIN node_embeddings e ON e.node_id = n.id
WHERE n.kind IN ('fact','intent')
  AND e.node_id IS NULL
  AND `+nodeTextExpr+` <> ''
ORDER BY n.id DESC
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeToEmbed
	for rows.Next() {
		var n NodeToEmbed
		if err := rows.Scan(&n.NodeID, &n.ExplID, &n.Kind, &n.Text); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// NodeSim is a node found similar to a query node.
type NodeSim struct {
	NodeID  int64
	Kind    string
	Sim     float64 // cosine similarity in [0,1]
	Summary string
}

// NearDuplicates returns other embedded nodes in the same exploration whose
// cosine similarity to nodeID is at least threshold, nearest first. It is the
// detection primitive behind dedup; it never mutates anything.
func (d *DB) NearDuplicates(nodeID int64, threshold float64, limit int) ([]NodeSim, error) {
	rows, err := d.Query(`
WITH target AS (
	SELECT embedding, exploration_id FROM node_embeddings WHERE node_id = $1
)
SELECT e.node_id, e.kind, 1 - (e.embedding <=> t.embedding) AS sim,
       COALESCE(NULLIF(n.payload->>'summary',''), NULLIF(n.payload->>'text',''), '')
FROM node_embeddings e
JOIN target t ON e.exploration_id = t.exploration_id
JOIN exploration_nodes n ON n.id = e.node_id
WHERE e.node_id <> $1
  AND 1 - (e.embedding <=> t.embedding) >= $2
ORDER BY e.embedding <=> t.embedding
LIMIT $3`, nodeID, threshold, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeSim
	for rows.Next() {
		var s NodeSim
		if err := rows.Scan(&s.NodeID, &s.Kind, &s.Sim, &s.Summary); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
