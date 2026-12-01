package server

import (
	"context"
	"testing"
	"time"
)

func TestBrowserPool(t *testing.T) {
	clk := time.Unix(1000, 0)
	cfg := sharedBrowserConfig{ProfileDir: t.TempDir(), Now: func() time.Time { return clk }}
	p := newBrowserPool(context.Background(), cfg, 2)

	a := p.For("task-1")
	if a == nil {
		t.Fatal("For should create an instance")
	}
	clk = clk.Add(time.Second)
	if p.For("task-1") != a {
		t.Error("same scope should reuse the instance")
	}
	clk = clk.Add(time.Second)
	b := p.For("task-2")
	if b == a {
		t.Error("a different scope should be a different instance")
	}

	if p.Get("task-1") != a {
		t.Error("Get should return the existing instance")
	}
	if p.Get("nope") != nil {
		t.Error("Get for a missing scope should be nil")
	}

	// task-2 is most recently used → Primary.
	if p.Primary() != b {
		t.Error("Primary should be the MRU (task-2)")
	}
	clk = clk.Add(time.Second)
	_ = p.For("task-1") // touch task-1 → now MRU
	if p.Primary() != a {
		t.Error("Primary should follow MRU (task-1 after touch)")
	}

	// cap=2: creating task-3 evicts the LRU idle browser (task-2).
	clk = clk.Add(time.Second)
	if c := p.For("task-3"); c == nil {
		t.Fatal("For task-3")
	}
	if p.Get("task-2") != nil {
		t.Error("the LRU idle browser (task-2) should have been evicted")
	}
	if p.Get("task-1") == nil || p.Get("task-3") == nil {
		t.Error("task-1 and task-3 should remain")
	}
	if got := len(p.List()); got != 2 {
		t.Errorf("List len = %d, want 2", got)
	}

	p.Close("task-1")
	if p.Get("task-1") != nil {
		t.Error("Close should remove the scope")
	}

	p.Shutdown()
	if len(p.List()) != 0 {
		t.Error("Shutdown should empty the pool")
	}
}
