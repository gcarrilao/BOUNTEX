package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestInferAuthPhase(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		{"record_auth marker", "An identity 'owner' is established and recorded via record_auth, verified live via GET /api/v4/accounts", true},
		{"two auth-recon markers", "Map the reauth recipe and the liveness oracle for the session", true},
		{"authartifact word", "Produce the AuthArtifact for the program", true},
		{"login is not enough", "Test the login form for SQL injection and auth bypass", false},
		{"plain recon", "Enumerate the v4 account and workspace endpoints reachable with the owner identity", false},
		{"empty", "", false},
	}
	for _, c := range cases {
		if got := inferAuthPhase(c.text); got != c.want {
			t.Errorf("%s: inferAuthPhase(%q)=%v, want %v", c.name, c.text, got, c.want)
		}
	}
}

func TestGoalPhaseExplicitTagWins(t *testing.T) {
	// An explicit phase tag is authoritative over text inference.
	pl, _ := json.Marshal(map[string]any{"phase": "recon", "text": "recorded via record_auth"})
	n := &db.Node{Kind: db.KindGoal, Payload: pl}
	if got := goalPhase(n); got != phaseRecon {
		t.Fatalf("explicit phase tag ignored: goalPhase=%q, want %q", got, phaseRecon)
	}
	// With no tag, auth is inferred from the text.
	pl2, _ := json.Marshal(map[string]any{"text": "establish and record_auth the owner session"})
	if got := goalPhase(&db.Node{Kind: db.KindGoal, Payload: pl2}); got != phaseAuth {
		t.Fatalf("auth not inferred: goalPhase=%q, want %q", got, phaseAuth)
	}
}
