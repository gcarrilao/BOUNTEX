package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/embed"
)

const (
	embedBatchSize        = 32
	embedIdleInterval     = 30 * time.Second
	embedBackoffInterval  = 10 * time.Second
	defaultDedupThreshold = 0.93
)

// embeddingEnabled defaults on; set ARTEX_EMBEDDER_ENABLED=off|0|false to skip.
func embeddingEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_EMBEDDER_ENABLED"))) {
	case "off", "0", "false", "no":
		return false
	default:
		return true
	}
}

// dedupMode is "log" (default, observe only) or "off" (embed but do not report
// near-duplicates). Nothing in Phase 1 mutates or drops a node.
func dedupMode() string {
	if strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_DEDUP_MODE"))) == "off" {
		return "off"
	}
	return "log"
}

func dedupThreshold() float64 {
	if v := strings.TrimSpace(os.Getenv("ARTEX_DEDUP_THRESHOLD")); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 && f <= 1 {
			return f
		}
	}
	return defaultDedupThreshold
}

// embeddingLoop embeds fact and intent nodes that have no vector yet — the
// existing backlog first, then newly created ones — across every exploration,
// and logs near-duplicates it detects. It is best-effort: if the embedder is
// unavailable it backs off and retries, and no hunt-path operation ever waits
// on it.
func (s *Server) embeddingLoop(ctx context.Context) {
	if !embeddingEnabled() {
		log.Printf("[embed] disabled via ARTEX_EMBEDDER_ENABLED")
		return
	}
	cl := embed.FromEnv()
	// Wait for the embedder to answer before the first batch.
	for cl.Health(ctx) != nil {
		if sleepCtx(ctx, embedBackoffInterval) {
			return
		}
	}
	threshold := dedupThreshold()
	mode := dedupMode()
	log.Printf("[embed] embedder ready (model=%s); dedup=%s threshold=%.2f", cl.Model(), mode, threshold)

	for {
		n, err := s.embedBatch(ctx, cl, threshold, mode)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			log.Printf("[embed] batch error (backing off): %v", err)
			if sleepCtx(ctx, embedBackoffInterval) {
				return
			}
		case n >= embedBatchSize:
			// A full batch likely means more is pending: drain without delay.
			continue
		default:
			if sleepCtx(ctx, embedIdleInterval) {
				return
			}
		}
	}
}

// embedBatch embeds one batch of pending nodes and returns how many it embedded.
func (s *Server) embedBatch(ctx context.Context, cl *embed.Client, threshold float64, mode string) (int, error) {
	nodes, err := s.m.pg.ListNodesNeedingEmbedding(embedBatchSize)
	if err != nil {
		return 0, err
	}
	done := 0
	for _, nd := range nodes {
		if ctx.Err() != nil {
			return done, nil
		}
		vec, err := cl.Embed(ctx, nd.Text)
		if err != nil {
			// Embedder hiccup: return what we did; the loop backs off and retries.
			return done, err
		}
		sum := sha256.Sum256([]byte(nd.Text))
		hash := hex.EncodeToString(sum[:])
		if err := s.m.pg.UpsertNodeEmbedding(nd.NodeID, nd.ExplID, nd.Kind, cl.Model(), hash, vec); err != nil {
			log.Printf("[embed] upsert node %d: %v", nd.NodeID, err)
			continue
		}
		done++
		if mode != "off" {
			if dups, derr := s.m.pg.NearDuplicates(nd.NodeID, threshold, 3); derr == nil && len(dups) > 0 {
				top := dups[0]
				log.Printf("[embed] near-duplicate: node %d (%s) ~ node %d sim=%.3f: %q",
					nd.NodeID, nd.Kind, top.NodeID, top.Sim, embedClip(nd.Text, 80))
			}
		}
	}
	return done, nil
}

func embedClip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
