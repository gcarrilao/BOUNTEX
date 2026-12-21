package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// AuthArtifact is the verified output of the AUTH phase: the program's auth,
// reauth and refresh methods, a discriminating liveness oracle, the session TTL
// and a verified reauth recipe. It is the deterministic *contract* an auth agent
// fills (via record_auth); the agent does the discovery (reads traffic + JS,
// reasons about every auth leg), the gate only checks completeness. Recon and
// pentest read a complete AuthArtifact to reuse the auth methods — send as the
// minted identity, and re-authenticate with the recipe when a session dies
// mid-sweep — instead of re-discovering them.
type AuthArtifact struct {
	Host            string         `json:"host"`             // scheme://host the artifact covers
	LoginLegs       []AuthLeg      `json:"login_legs"`       // (a) every auth entry point found
	SessionMaterial []string       `json:"session_material"` // (b) cookie names / "bearer"
	LivenessOracle  LivenessOracle `json:"liveness_oracle"`  // (c) an authcheck that discriminates
	Refresh         ReauthRecipe   `json:"refresh"`          // (d) the reauth/refresh recipe (verified)
	TTLSeconds      int            `json:"ttl_seconds"`      // (e) estimated session lifetime
	TTLSource       string         `json:"ttl_source,omitempty"`
	JSReviewed      []string       `json:"js_reviewed"` // (f) the JS files actually read for machinery
	IdentityName    string         `json:"identity_name,omitempty"`
}

// AuthLeg is one authentication entry point the agent identified.
type AuthLeg struct {
	Kind     string `json:"kind"`   // login | sso | oauth | magic_link | mfa | device | refresh | logout
	Method   string `json:"method"` // HTTP method
	URL      string `json:"url"`
	Notes    string `json:"notes,omitempty"`
	Evidence string `json:"evidence,omitempty"` // a captured exchange id / seq
}

// LivenessOracle is an authcheck endpoint proven to discriminate: it answers
// differently when sent with a live session than when sent anonymously, so a
// "200 for anyone" endpoint can never pass as proof of a live session.
type LivenessOracle struct {
	URL          string `json:"url"`
	AuthedStatus int    `json:"authed_status"`
	AnonStatus   int    `json:"anon_status"`
}

func (o LivenessOracle) discriminates() bool {
	return strings.TrimSpace(o.URL) != "" &&
		o.AuthedStatus >= 200 && o.AuthedStatus < 300 &&
		o.AnonStatus != o.AuthedStatus
}

// ReauthStep is one declarative step of a reauth recipe (e.g. GET csrf, then
// POST refresh). The ARTEX executor runs these server-side against the sealed
// identity material; it is never a loose script.
type ReauthStep struct {
	Name     string            `json:"name"`
	Method   string            `json:"method"`
	URL      string            `json:"url"`
	Headers  map[string]string `json:"headers,omitempty"`
	Extract  map[string]string `json:"extract,omitempty"` // var -> where to read it (set-cookie/body/header)
	Evidence string            `json:"evidence,omitempty"`
}

// ReauthRecipe is how the session is renewed. Kind http_replay renews via a
// captured refresh/login replay; browser_login re-establishes via a login macro
// (operator clears CAPTCHA/OTP once); relogin is a full credential re-login.
// A recipe passes the gate only when it is Verified (proven to re-green the
// liveness oracle) or explicitly HITLRequired (needs a human to re-establish).
type ReauthRecipe struct {
	Kind         string       `json:"kind"` // http_replay | browser_login | relogin
	Steps        []ReauthStep `json:"steps,omitempty"`
	TokenSink    string       `json:"token_sink,omitempty"` // "cookie:<names>" | "bearer"
	Verified     bool         `json:"verified"`             // proven to re-green the oracle
	HITLRequired bool         `json:"hitl_required"`        // needs a human (CAPTCHA/SMS/OTP)
	Notes        string       `json:"notes,omitempty"`
}

// MissingChecks lists which of the six mandatory parts are absent or unproven.
// Empty => the artifact is complete and recon/pentest may rely on it.
func (a AuthArtifact) MissingChecks() []string {
	var missing []string
	if len(validLegs(a.LoginLegs)) == 0 {
		missing = append(missing, "(a) login_legs: at least one auth entry point (login/sso/oauth/…) with a url")
	}
	if len(nonEmptyTrimmed(a.SessionMaterial)) == 0 {
		missing = append(missing, "(b) session_material: the session cookie name(s) or \"bearer\"")
	}
	if !a.LivenessOracle.discriminates() {
		missing = append(missing, "(c) liveness_oracle: an authcheck that discriminates (2xx authed, different status anon)")
	}
	if strings.TrimSpace(a.Refresh.Kind) == "" || !(a.Refresh.Verified || a.Refresh.HITLRequired) {
		missing = append(missing, "(d) refresh: a reauth recipe that is verified (re-greens the oracle) or marked hitl_required")
	}
	if a.TTLSeconds <= 0 {
		missing = append(missing, "(e) ttl_seconds: an estimated session lifetime (jwt exp / expires_in / cookie max-age)")
	}
	if len(nonEmptyTrimmed(a.JSReviewed)) == 0 {
		missing = append(missing, "(f) js_reviewed: the client JS actually read for the session machinery")
	}
	return missing
}

func validLegs(legs []AuthLeg) []AuthLeg {
	out := make([]AuthLeg, 0, len(legs))
	for _, l := range legs {
		if strings.TrimSpace(l.Kind) != "" && strings.TrimSpace(l.URL) != "" {
			out = append(out, l)
		}
	}
	return out
}

func (a AuthArtifact) CompactSummary() string {
	legKinds := make([]string, 0, len(a.LoginLegs))
	for _, l := range validLegs(a.LoginLegs) {
		legKinds = append(legKinds, l.Kind)
	}
	refresh := strings.TrimSpace(a.Refresh.Kind)
	if a.Refresh.Verified {
		refresh += "(verified)"
	} else if a.Refresh.HITLRequired {
		refresh += "(hitl)"
	}
	return fmt.Sprintf("legs=[%s] material=%d oracle=%s(%d/%d) refresh=%s ttl=%ds js=%d",
		strings.Join(legKinds, ","),
		len(nonEmptyTrimmed(a.SessionMaterial)),
		strings.TrimSpace(a.LivenessOracle.URL),
		a.LivenessOracle.AuthedStatus, a.LivenessOracle.AnonStatus,
		refresh, a.TTLSeconds, len(nonEmptyTrimmed(a.JSReviewed)))
}

// --- storage as a fact subtype (zero schema migration, mirrors discovery_gate) ---

func decodeAuthArtifactNode(n *db.Node) (AuthArtifact, bool) {
	if n == nil || n.Kind != db.KindFact {
		return AuthArtifact{}, false
	}
	var p struct {
		Subtype  string        `json:"subtype"`
		Artifact *AuthArtifact `json:"artifact"`
	}
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != db.FactSubtypeAuthArtifact || p.Artifact == nil {
		return AuthArtifact{}, false
	}
	return *p.Artifact, true
}

func authHostKey(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimPrefix(h, "https://")
	h = strings.TrimPrefix(h, "http://")
	h = strings.TrimSuffix(strings.SplitN(h, "/", 2)[0], "/")
	// Collapse sibling zones/subdomains of one app onto a single key so a reused
	// auth recipe crosses them (see canonical.go). A no-op without a loaded map.
	return canonicalHost(h)
}

// hasCompleteAuthArtifact reports whether a verified, complete AuthArtifact
// exists (optionally for a given host). The AUTH-phase soft gate uses this as a
// readiness signal for recon; it is never a hard lock.
func hasCompleteAuthArtifact(ts *db.ExplorationStore, host string) bool {
	_, ok := getCompleteAuthArtifact(ts, host)
	return ok
}

// getCompleteAuthArtifact returns the stored, complete AuthArtifact so recon and
// pentest can reuse the auth methods. With host == "" it returns any complete one.
func getCompleteAuthArtifact(ts *db.ExplorationStore, host string) (AuthArtifact, bool) {
	if ts == nil {
		return AuthArtifact{}, false
	}
	nodes, err := ts.ListByKind(db.KindFact, 500)
	if err != nil {
		return AuthArtifact{}, false
	}
	want := authHostKey(host)
	for _, n := range nodes {
		art, ok := decodeAuthArtifactNode(n)
		if !ok || len(art.MissingChecks()) != 0 {
			continue
		}
		if want == "" || authHostKey(art.Host) == want {
			return art, true
		}
	}
	return AuthArtifact{}, false
}

// listCompleteAuthArtifacts returns every verified, complete AuthArtifact in the
// task graph (one per host, last writer wins), so the planner can present the
// established sessions that recon and pentest should reuse instead of
// re-discovering. Order is first-seen host order; it is a read, never a gate.
func listCompleteAuthArtifacts(ts *db.ExplorationStore) []AuthArtifact {
	if ts == nil {
		return nil
	}
	nodes, err := ts.ListByKind(db.KindFact, 500)
	if err != nil {
		return nil
	}
	byHost := map[string]AuthArtifact{}
	var order []string
	for _, n := range nodes {
		art, ok := decodeAuthArtifactNode(n)
		if !ok || len(art.MissingChecks()) != 0 {
			continue
		}
		k := authHostKey(art.Host)
		if _, seen := byHost[k]; !seen {
			order = append(order, k)
		}
		byHost[k] = art
	}
	out := make([]AuthArtifact, 0, len(order))
	for _, k := range order {
		out = append(out, byHost[k])
	}
	return out
}

// getProgramAuthArtifact returns the most recent complete AuthArtifact recorded
// for host by ANY task (program-level reuse via a cross-exploration read), so a
// new task re-establishes the identity from the verified recipe instead of
// re-discovering auth. host must be concrete; "" returns none.
func getProgramAuthArtifact(ts *db.ExplorationStore, host string) (AuthArtifact, bool) {
	if ts == nil {
		return AuthArtifact{}, false
	}
	key := authHostKey(host)
	if key == "" {
		return AuthArtifact{}, false
	}
	nodes, err := ts.ListFactsBySubtypeHost(db.FactSubtypeAuthArtifact, key, 50)
	if err != nil {
		return AuthArtifact{}, false
	}
	for _, n := range nodes { // newest first
		art, ok := decodeAuthArtifactNode(n)
		if !ok || len(art.MissingChecks()) != 0 {
			continue
		}
		return art, true
	}
	return AuthArtifact{}, false
}

// SeedReusableAuthArtifact copies the program's most recent complete AuthArtifact
// for host into ts (a new task's graph) when ts does not already hold a complete
// one for that host, so recon/pentest reuse the verified recipe — re-establishing
// the identity from it — instead of re-discovering auth. Returns a one-line summary
// when something was seeded. The live SESSION is never copied (sessions are
// task-scoped and short-lived); only the verified recipe travels, and the agent
// re-hydrates the identity from it. Exported for the server's task-seed step.
func SeedReusableAuthArtifact(ts *db.ExplorationStore, host string) (string, bool) {
	if ts == nil {
		return "", false
	}
	if _, have := getCompleteAuthArtifact(ts, host); have {
		return "", false // this task already recorded its own
	}
	art, ok := getProgramAuthArtifact(ts, host)
	if !ok {
		return "", false
	}
	if _, err := recordAuthArtifactFact(ts, 0, art); err != nil {
		return "", false
	}
	return fmt.Sprintf("%s [reused] %s", authHostKey(art.Host), art.CompactSummary()), true
}

func recordAuthArtifactFact(ts *db.ExplorationStore, intentID int64, art AuthArtifact) (int64, error) {
	if ts == nil {
		return 0, nil
	}
	payload := map[string]any{
		"subtype":    db.FactSubtypeAuthArtifact,
		"host":       authHostKey(art.Host),
		"artifact":   art,
		"summary":    fmt.Sprintf("Auth methods captured for %s (%s)", authHostKey(art.Host), art.CompactSummary()),
		"source":     "tool_output",
		"confidence": "observed",
		"evidence":   art.CompactSummary(),
	}
	id, err := ts.AddNode(db.KindFact, payload, 0, "confirmed", "system", nil)
	if err != nil {
		return 0, err
	}
	if intentID > 0 {
		_ = ts.Link(intentID, db.RelYields, id)
	}
	return id, nil
}
