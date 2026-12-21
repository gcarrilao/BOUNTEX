package agent

import (
	"fmt"
	"strings"
)

// authPhaseField is the envelope field name of the auth-phase host/identity lines.
const authPhaseField = "auth_sessions"

// plannerAuthTop caps how many established sessions the auth-phase block lists.
const plannerAuthTop = 6

// authPhaseBlock is the planner's AUTH-phase readiness view: the verified
// AuthArtifact(s) this program has already established. It is the soft gate that
// advances the hunt past auth — a priority prior expressed as prompt text, never a
// lock (scope stays the only veto). When a session is established the planner is
// told to REUSE it — send as the minted identity via X-Bountex-Identity, re-auth
// with the recipe on a 401 — and to prefer recon/pentest directions on that host
// over re-mapping the login; the auth legs themselves (login, refresh, reset,
// sso/oauth) are flagged as premium pentest targets. When nothing is established
// yet the block is empty, so auth-phase work keeps its natural priority. Host and
// identity names come from recorded traffic, so the lines are framed as data.
func (t *ToolSet) authPhaseBlock(env dataEnvelope) string {
	if t.ts == nil {
		return ""
	}
	arts := listCompleteAuthArtifacts(t.ts)
	if len(arts) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n\n[Auth phase — %d established session(s) to REUSE, not re-discover] "+
		"For each host below the AUTH phase is complete: send requests as the named identity with the "+
		"X-Bountex-Identity header (recon maps the authed surface, pentest runs authz_matrix as it), and on a "+
		"401/expiry call identity_refresh before re-discovering. If the identity is not live yet (a recipe REUSED "+
		"from a prior task — no session minted in this task), re-establish it first from the recipe "+
		"(identity_set/identity_refresh, or relogin with the task credentials) before reusing. Prefer recon/pentest directions on these hosts "+
		"over re-mapping the login. The auth legs (login, refresh, reset, sso/oauth) are themselves premium "+
		"pentest targets — auth bypass, token leakage, account takeover — so feed them to authz_matrix.", len(arts))
	lines := make([]string, 0, len(arts))
	for i, a := range arts {
		if i == plannerAuthTop {
			break
		}
		id := strings.TrimSpace(a.IdentityName)
		if id == "" {
			id = "(identity unnamed — set identity_name on record_auth)"
		}
		refresh := strings.TrimSpace(a.Refresh.Kind)
		switch {
		case a.Refresh.Verified:
			refresh += " verified"
		case a.Refresh.HITLRequired:
			refresh += " hitl"
		}
		lines = append(lines, fmt.Sprintf("%s — identity=%s · oracle=%s(%d/%d) · refresh=%s · ttl=%ds · legs=%d",
			authHostKey(a.Host), id,
			strings.TrimSpace(a.LivenessOracle.URL), a.LivenessOracle.AuthedStatus, a.LivenessOracle.AnonStatus,
			refresh, a.TTLSeconds, len(validLegs(a.LoginLegs))))
	}
	b.WriteString("\n")
	b.WriteString(env.wrap(authPhaseField, "- "+strings.Join(lines, "\n- ")))
	if len(arts) > plannerAuthTop {
		fmt.Fprintf(&b, "\n… and %d more", len(arts)-plannerAuthTop)
	}
	return b.String()
}
