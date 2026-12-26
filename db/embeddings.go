package db

import (
	"database/sql"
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

// NoveltyInfo is the advisory value-of-information novelty signal for one open
// intent (Phase 3 D): how unlike it is to the nearest OTHER intent in the same
// task. Novelty is 1 - cosine similarity to that nearest intent (1.0 when the
// intent has no embedded peer yet). NearestID/NearestSim/NearestSummary describe
// that peer so the planner can see which direction a low-novelty intent likely
// duplicates. Purely advisory: never a claiming gate, never reorders anything.
type NoveltyInfo struct {
	Novelty        float64
	NearestID      int64
	NearestSim     float64
	NearestSummary string
}

// NoveltyBaseline is the per-task distribution of intent nearest-neighbour
// cosine similarities (population mean and sd over every embedded intent in the
// task). That baseline is strongly task-dependent: measured across real tasks
// the mean nearest-neighbour similarity ranges ~0.80–0.93 because intents share
// templated "serves goal #N: test <host> for <class>" language that floors every
// pairwise similarity high. A fixed absolute duplicate threshold therefore
// cannot work (it flags ~everything in a templated task and nothing in a
// spread-out one); a near-duplicate is flagged relative to this baseline
// (mean + k·sd), not an absolute cut.
type NoveltyBaseline struct {
	Mean float64
	Sd   float64
}

// IntentNovelty computes the advisory novelty signal for every embedded open
// intent in the exploration, plus the task's own nearest-neighbour similarity
// baseline (over ALL its embedded intents) so the caller can flag duplicates
// relative to that baseline rather than against a fixed cut. For each open
// intent it finds its single nearest OTHER intent by cosine distance and
// returns novelty = 1 - that similarity. Open intents not embedded yet are
// simply absent from the map (best-effort advice, never a gate). Read-only.
func (s *ExplorationStore) IntentNovelty(limit int) (map[int64]NoveltyInfo, NoveltyBaseline, error) {
	if limit <= 0 {
		limit = 50
	}
	var base NoveltyBaseline
	rows, err := s.db.Query(`
WITH nn AS (
	SELECT t.node_id, n.state, l.near_id, l.sim, l.summary
	FROM node_embeddings t
	JOIN exploration_nodes n ON n.id = t.node_id
	LEFT JOIN LATERAL (
		SELECT o.node_id AS near_id,
		       1 - (o.embedding <=> t.embedding) AS sim,
		       COALESCE(NULLIF(m.payload->>'summary',''), NULLIF(m.payload->>'text',''), '') AS summary
		FROM node_embeddings o
		JOIN exploration_nodes m ON m.id = o.node_id
		WHERE o.exploration_id = $1 AND o.kind = 'intent' AND o.node_id <> t.node_id
		ORDER BY o.embedding <=> t.embedding
		LIMIT 1
	) l ON true
	WHERE t.exploration_id = $1 AND t.kind = 'intent'
),
stats AS (
	SELECT avg(sim) AS mean, COALESCE(stddev_pop(sim), 0) AS sd
	FROM nn WHERE sim IS NOT NULL
)
SELECT nn.node_id, nn.near_id, nn.sim, nn.summary, stats.mean, stats.sd
FROM nn CROSS JOIN stats
WHERE nn.state = 'open'
LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, base, err
	}
	defer rows.Close()
	out := make(map[int64]NoveltyInfo)
	for rows.Next() {
		var id int64
		var nearID sql.NullInt64
		var sim, mean, sd sql.NullFloat64
		var summary sql.NullString
		if err := rows.Scan(&id, &nearID, &sim, &summary, &mean, &sd); err != nil {
			return nil, base, err
		}
		if mean.Valid {
			base.Mean = mean.Float64
		}
		if sd.Valid {
			base.Sd = sd.Float64
		}
		ni := NoveltyInfo{Novelty: 1.0}
		if nearID.Valid && sim.Valid {
			ni.NearestID = nearID.Int64
			ni.NearestSim = sim.Float64
			ni.NearestSummary = summary.String
			ni.Novelty = 1 - sim.Float64
			if ni.Novelty < 0 {
				ni.Novelty = 0
			}
		}
		out[id] = ni
	}
	return out, base, rows.Err()
}
