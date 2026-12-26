package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestProbeGateOffWhenDisabled(t *testing.T) {
	if NewProbeGate(&db.Node{Priority: 5}) != nil {
		t.Fatal("gate must be nil when ARTEX_IMPACT_GATING_ENABLED is unset")
	}
}

func TestProbeGatePreAuthorizedDeep(t *testing.T) {
	t.Setenv("ARTEX_IMPACT_GATING_ENABLED", "1")
	if NewProbeGate(&db.Node{Priority: 7}) != nil {
		t.Fatal("priority >= deep threshold must skip the gate")
	}
	if NewProbeGate(&db.Node{Priority: 5, Payload: json.RawMessage(`{"deep":true}`)}) != nil {
		t.Fatal("payload deep=true must skip the gate")
	}
	if NewProbeGate(&db.Node{Priority: 5}) == nil {
		t.Fatal("a low-priority intent must be gated when enabled")
	}
}

func TestProbeGateBlocksLowCeilingSurface(t *testing.T) {
	t.Setenv("ARTEX_IMPACT_GATING_ENABLED", "1")
	t.Setenv("ARTEX_IMPACT_PROBE_TURNS", "3")
	g := NewProbeGate(&db.Node{Priority: 5})
	if g == nil {
		t.Fatal("expected a gate")
	}
	// Write-back and durable-note tools are always free and never counted.
	for i := 0; i < 10; i++ {
		for _, free := range []string{"record_fact", "insert_assets", "report_finding", "record_lead", "record_object", "record_authz_test"} {
			if b, _ := g.Step(free); b {
				t.Fatalf("%s must be free of the probe gate", free)
			}
		}
	}
	// 3 active steps are allowed; the 4th is blocked with a wrap-up message.
	for i := 0; i < 3; i++ {
		if b, _ := g.Step("Bash"); b {
			t.Fatalf("active step %d should pass the probe budget", i+1)
		}
	}
	b, msg := g.Step("Bash")
	if !b || msg == "" {
		t.Fatalf("the 4th active step must be blocked, got block=%v msg=%q", b, msg)
	}
}

func TestProbeGateEscalatesOnEvidence(t *testing.T) {
	t.Setenv("ARTEX_IMPACT_GATING_ENABLED", "1")
	t.Setenv("ARTEX_IMPACT_PROBE_TURNS", "2")
	g := NewProbeGate(&db.Node{Priority: 5})
	g.Step("Bash")
	g.Step("Bash")
	if g.Escalated() {
		t.Fatal("gate must not be escalated before evidence")
	}
	g.Observe("record_authz_test", []byte(`{"outcome":"exposed"}`), false)
	if !g.Escalated() {
		t.Fatal("an exposed authz test must escalate the gate")
	}
	// Once escalated, active tools are no longer blocked.
	for i := 0; i < 20; i++ {
		if b, _ := g.Step("Bash"); b {
			t.Fatal("an escalated gate must not block active tools")
		}
	}
}

func TestBoundaryEvidence(t *testing.T) {
	cases := []struct {
		tool  string
		res   string
		isErr bool
		want  bool
	}{
		{"report_finding", "{}", false, true},
		{"report_finding", "{}", true, false}, // tool error → not evidence
		{"record_authz_test", "authz cell recorded: GET /x a->9 = exposed", false, true},
		{"record_authz_test", "authz cell recorded: GET /x a->9 = blocked", false, false},
		{"authz_matrix", "identity B response differs from owner", false, true},
		{"authz_matrix", "all identities consistent with owner", false, false},
		{"Bash", "the word exposed appears here", false, false}, // unrelated tool never escalates
	}
	for _, c := range cases {
		if _, got := boundaryEvidence(c.tool, []byte(c.res), c.isErr); got != c.want {
			t.Fatalf("boundaryEvidence(%s, %q, err=%v) = %v, want %v", c.tool, c.res, c.isErr, got, c.want)
		}
	}
}

// A nil gate is the "off" state: every method is a safe no-op and Escalated is true.
func TestNilProbeGateNoOp(t *testing.T) {
	var g *ProbeGate
	if b, _ := g.Step("Bash"); b {
		t.Fatal("nil gate must never block")
	}
	g.Observe("report_finding", []byte("{}"), false)
	if !g.Escalated() {
		t.Fatal("nil gate must report escalated (no ceiling)")
	}
}
