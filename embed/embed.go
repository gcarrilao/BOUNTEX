// Package embed turns text into vectors using a local embedding model served
// over HTTP (Ollama's /api/embeddings). It is best-effort: callers degrade
// gracefully when the embedder is unavailable, so nothing in the hunt path
// blocks on it. No text leaves the host — the model runs in a localhost-only
// container reached over the internal docker network.
package embed

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	// DefaultURL is the compose service name of the local embedder.
	DefaultURL = "http://embedder:11434"
	// DefaultModel matches the model pulled into the embedder volume.
	DefaultModel = "nomic-embed-text"
	// Dim is the embedding width of DefaultModel. The node_embeddings column is
	// vector(768); a model with a different width needs a new migration.
	Dim = 768
)

// Client calls a local Ollama-compatible embedding endpoint.
type Client struct {
	base  string
	model string
	hc    *http.Client
}

// New builds a client; empty arguments fall back to the defaults.
func New(base, model string) *Client {
	if strings.TrimSpace(base) == "" {
		base = DefaultURL
	}
	if strings.TrimSpace(model) == "" {
		model = DefaultModel
	}
	return &Client{
		base:  strings.TrimRight(strings.TrimSpace(base), "/"),
		model: strings.TrimSpace(model),
		hc:    &http.Client{Timeout: 30 * time.Second},
	}
}

// FromEnv reads ARTEX_EMBEDDER_URL and ARTEX_EMBEDDER_MODEL, falling back to the
// defaults, so the local embedder works with no configuration.
func FromEnv() *Client {
	return New(os.Getenv("ARTEX_EMBEDDER_URL"), os.Getenv("ARTEX_EMBEDDER_MODEL"))
}

// Model returns the model name this client embeds with.
func (c *Client) Model() string { return c.model }

type embedReq struct {
	Model  string `json:"model"`
	Prompt string `json:"prompt"`
}

type embedResp struct {
	Embedding []float32 `json:"embedding"`
}

// Embed returns the embedding of text, or an error if the embedder is
// unreachable or returns an unexpected shape.
func (c *Client) Embed(ctx context.Context, text string) ([]float32, error) {
	body, err := json.Marshal(embedReq{Model: c.model, Prompt: text})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/embeddings", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("embedder returned %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var er embedResp
	if err := json.NewDecoder(resp.Body).Decode(&er); err != nil {
		return nil, err
	}
	if len(er.Embedding) == 0 {
		return nil, fmt.Errorf("embedder returned an empty embedding")
	}
	return er.Embedding, nil
}

// Health reports whether the embedder answers and lists its model tags.
func (c *Client) Health(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/tags", nil)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("embedder health %d", resp.StatusCode)
	}
	return nil
}
