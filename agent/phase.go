package agent

import (
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Hunt phases over one exploration graph (see docs/triple-graph.md). A goal node
// carries its phase in payload.phase; recon and pentest are the default working
// phases, auth is the prerequisite that must produce a verified AuthArtifact.
const (
	phaseAuth    = "auth"
	phaseRecon   = "recon"
	phasePentest = "pentest"
)

// goalPhase returns a goal node's hunt phase. It prefers the explicit
// payload.phase tag (set deterministically by the launcher / set_goals) and
// falls back to inferring the AUTH phase from the goal text, so the auth gate
// also binds goals that predate explicit tagging. Empty when neither applies.
func goalPhase(n *db.Node) string {
	if n == nil || n.Kind != db.KindGoal {
		return ""
	}
	var p struct {
		Phase string `json:"phase"`
		Text  string `json:"text"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	if ph := strings.ToLower(strings.TrimSpace(p.Phase)); ph == phaseAuth || ph == phaseRecon || ph == phasePentest {
		return ph
	}
	if inferAuthPhase(p.Text) {
		return phaseAuth
	}
	return ""
}

// inferAuthPhase reports whether a goal's text is an AUTH-phase (auth-recon)
// objective, by markers specific to the auth-recon mission — not merely the word
// "login", which is just as often a pentest target. Deterministic, conservative:
// it only fires on vocabulary that identifies the session-machinery mapping goal.
func inferAuthPhase(text string) bool {
	t := strings.ToLower(text)
	if strings.Contains(t, "record_auth") ||
		strings.Contains(t, "authartifact") ||
		strings.Contains(t, "auth_artifact") ||
		strings.Contains(t, "auth artifact") {
		return true
	}
	two := 0
	for _, m := range []string{"reauth", "liveness oracle", "session material", "identity_set", "refresh recipe", "auth-recon", "auth recon"} {
		if strings.Contains(t, m) {
			two++
		}
	}
	return two >= 2
}
