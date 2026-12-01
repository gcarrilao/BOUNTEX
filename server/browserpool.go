package server

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// maxConcurrentBrowsers caps how many Chromium instances the pool keeps alive at
// once (one per profile scope — per task/session/run or per identity). Over the
// cap, the least-recently-used idle browser is stopped to make room.
const maxConcurrentBrowsers = 8

// browserPool owns one *sharedBrowser per profile scope, so several role / task
// browsers can run and be watched concurrently (P1b). Each entry is a dedicated
// Chromium process with its own isolated profile; a scope is launched lazily by
// its caller via Ensure(). The single-browser era kept exactly one instance and
// restarted it on every scope change — the pool removes that serialization.
type browserPool struct {
	parent context.Context
	cfg    sharedBrowserConfig
	max    int

	mu    sync.Mutex
	items map[string]*browserPoolEntry
}

type browserPoolEntry struct {
	b        *sharedBrowser
	scope    string
	lastUsed time.Time
}

func newBrowserPool(parent context.Context, cfg sharedBrowserConfig, max int) *browserPool {
	if max <= 0 {
		max = maxConcurrentBrowsers
	}
	return &browserPool{parent: parent, cfg: cfg, max: max, items: map[string]*browserPoolEntry{}}
}

func (p *browserPool) now() time.Time {
	if p.cfg.Now != nil {
		return p.cfg.Now()
	}
	return time.Now()
}

// For returns the browser for scope, creating it if absent, and marks it most
// recently used. Creating a new scope past the cap evicts the least-recently-used
// idle browser first. The returned browser is not yet launched — the caller runs
// Ensure() to start Chromium.
func (p *browserPool) For(scope string) *sharedBrowser {
	scope = sanitizeProfileScope(scope)
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.items[scope]; e != nil {
		e.lastUsed = p.now()
		return e.b
	}
	if len(p.items) >= p.max {
		p.evictLRULocked()
	}
	b := newSharedBrowser(p.parent, p.cfg)
	p.items[scope] = &browserPoolEntry{b: b, scope: scope, lastUsed: p.now()}
	return b
}

// Get returns the browser for scope without creating one (nil if absent). It is
// a passive peek and does not update recency (only For marks a browser as used).
func (p *browserPool) Get(scope string) *sharedBrowser {
	scope = sanitizeProfileScope(scope)
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.items[scope]; e != nil {
		return e.b
	}
	return nil
}

// Primary returns the most-recently-used browser (nil if the pool is empty). The
// operator UI, which watches whatever browser is currently being driven, uses it
// when no explicit scope is selected.
func (p *browserPool) Primary() *sharedBrowser {
	p.mu.Lock()
	defer p.mu.Unlock()
	var best *browserPoolEntry
	for _, e := range p.items {
		if best == nil || e.lastUsed.After(best.lastUsed) {
			best = e
		}
	}
	if best == nil {
		return nil
	}
	return best.b
}

// browserPoolItem is a pooled browser's summary for the UI's browser selector.
type browserPoolItem struct {
	Scope  string              `json:"scope"`
	Busy   bool                `json:"busy"`
	Status SharedBrowserStatus `json:"status"`
}

// List returns every pooled browser, most-recently-used first.
func (p *browserPool) List() []browserPoolItem {
	p.mu.Lock()
	entries := make([]*browserPoolEntry, 0, len(p.items))
	for _, e := range p.items {
		entries = append(entries, e)
	}
	p.mu.Unlock()
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].lastUsed.After(entries[j].lastUsed) })
	out := make([]browserPoolItem, 0, len(entries))
	for _, e := range entries {
		out = append(out, browserPoolItem{Scope: e.scope, Busy: e.b.Busy(), Status: e.b.Status()})
	}
	return out
}

// Close stops and removes the browser for scope.
func (p *browserPool) Close(scope string) {
	scope = sanitizeProfileScope(scope)
	p.mu.Lock()
	e := p.items[scope]
	delete(p.items, scope)
	p.mu.Unlock()
	if e != nil {
		e.b.Stop()
	}
}

// Shutdown stops every pooled browser.
func (p *browserPool) Shutdown() {
	p.mu.Lock()
	entries := make([]*browserPoolEntry, 0, len(p.items))
	for _, e := range p.items {
		entries = append(entries, e)
	}
	p.items = map[string]*browserPoolEntry{}
	p.mu.Unlock()
	for _, e := range entries {
		e.b.Stop()
	}
}

// poolBrowserBridge adapts the pool to the agent's cookie bridge
// (browser_harvest / browser_seed): it resolves the current run's pooled browser
// from the RunInfo in ctx, so harvest/seed act on that role's live session.
type poolBrowserBridge struct{ pool *browserPool }

func (p poolBrowserBridge) browser(ctx context.Context) *sharedBrowser {
	if p.pool == nil {
		return nil
	}
	return p.pool.Get(browserProfileScope(agent.RunInfoFrom(ctx)))
}

func (p poolBrowserBridge) GetCookies(ctx context.Context, host string) (string, error) {
	b := p.browser(ctx)
	if b == nil {
		return "", errors.New("no shared browser for this run")
	}
	return b.GetCookies(ctx, host)
}

func (p poolBrowserBridge) SetCookies(ctx context.Context, host, cookie string) error {
	b := p.browser(ctx)
	if b == nil {
		return errors.New("no shared browser for this run")
	}
	return b.SetCookies(ctx, host, cookie)
}

// evictLRULocked stops and removes the least-recently-used idle browser. Busy
// browsers (operator hold or a live lease) are never evicted; if every browser is
// busy nothing is evicted and the pool temporarily exceeds its cap. Caller holds p.mu.
func (p *browserPool) evictLRULocked() {
	var victim *browserPoolEntry
	for _, e := range p.items {
		if e.b.Busy() {
			continue
		}
		if victim == nil || e.lastUsed.Before(victim.lastUsed) {
			victim = e
		}
	}
	if victim == nil {
		return
	}
	delete(p.items, victim.scope)
	// Stop outside the lock would be nicer, but Stop takes its own locks and does
	// not re-enter the pool, so calling it here is safe and keeps eviction atomic.
	go victim.b.Stop()
}
