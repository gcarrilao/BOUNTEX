package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// recordAuth is the AUTH phase's output contract. The auth agent does the
// discovery — reads the captured traffic, downloads and reads the client JS, and
// reasons about every auth leg (login, SSO, OAuth, refresh/rotation, MFA, device,
// the liveness oracle) — then calls record_auth with the structured result. The
// tool verifies the artifact is complete (all six mandatory parts, a
// discriminating oracle, a verified-or-HITL recipe) before storing it as a fact,
// so a half-mapped or self-asserted auth flow cannot pass. Recon and pentest read
// the stored artifact to reuse the auth methods instead of re-discovering them.
func (t *ToolSet) recordAuth() actool.CoreTool {
	return writeTool(
		"record_auth",
		"Record the program's auth/reauth/refresh methods after you have read the traffic AND the client JS: every login leg, the session material, a liveness oracle you proved discriminates (2xx authed vs a different status anon), the session TTL, the JS you read, and a reauth recipe you VERIFIED re-greens the oracle (or marked hitl_required). Stored for recon and pentest to reuse — do not make them re-discover auth.",
		obj(map[string]any{
			"host": str("scheme://host the artifact covers, e.g. https://zapier.com"),
			"login_legs": map[string]any{"type": "array", "description": "every auth entry point found: [{kind: login|sso|oauth|magic_link|mfa|device|refresh|logout, method, url, notes, evidence(seq)}]", "items": map[string]any{"type": "object"}},
			"session_material": map[string]any{"type": "array", "description": "where the session lives: cookie name(s) (prefer __Host-/__Secure-) and/or \"bearer\"", "items": map[string]any{"type": "string"}},
			"liveness_oracle": obj(map[string]any{
				"url":           str("an authcheck endpoint you probed both authed and anon"),
				"authed_status": map[string]any{"type": "integer", "description": "status with a live session (must be 2xx)"},
				"anon_status":   map[string]any{"type": "integer", "description": "status with NO session (must differ from authed, else it is a false oracle)"},
			}, "url", "authed_status", "anon_status"),
			"refresh": obj(map[string]any{
				"kind":          str("http_replay | browser_login | relogin"),
				"steps":         map[string]any{"type": "array", "description": "declarative steps: [{name, method, url, headers{}, extract{var: set-cookie|body|header}, evidence}]", "items": map[string]any{"type": "object"}},
				"token_sink":    str("cookie:<names> | bearer"),
				"verified":      map[string]any{"type": "boolean", "description": "true only if you replayed the recipe and the oracle went green again"},
				"hitl_required": map[string]any{"type": "boolean", "description": "true if re-auth needs a human (CAPTCHA/SMS/OTP) — then verified may be false"},
				"notes":         str("anything the executor needs"),
			}, "kind"),
			"ttl_seconds": map[string]any{"type": "integer", "description": "estimated session lifetime: jwt exp-iat / expires_in / cookie max-age"},
			"ttl_source":  str("where the ttl came from"),
			"js_reviewed": map[string]any{"type": "array", "description": "the client JS files you actually read for the session machinery (urls)", "items": map[string]any{"type": "string"}},
			"identity_name": str("the identity you minted for this session (identity_set), so recon/pentest send as it"),
		}, "host", "login_legs", "session_material", "liveness_oracle", "refresh", "ttl_seconds", "js_reviewed"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("record_auth requires a task/exploration context"), nil
			}
			var art AuthArtifact
			if err := json.Unmarshal(in, &art); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if missing := art.MissingChecks(); len(missing) > 0 {
				return actool.Errorf("auth_artifact incomplete; missing: " + strings.Join(missing, "; ")), nil
			}
			if _, err := recordAuthArtifactFact(t.ts, t.ownerNode, art); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("recorded auth methods for " + authHostKey(art.Host) + " (" + art.CompactSummary() + ")"), nil
		})
}
