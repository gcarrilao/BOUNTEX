// Package authz is the role-aware access-control engine (P3, see
// specs/P3-authz-matrix.md). It replays a request as several identities and
// computes deterministic structural flags comparing an attacker identity's
// response against the baseline (owner) response — the signals of a possible
// BOLA/BFLA/IDOR. It makes NO semantic judgement: whether a flag is a real
// finding is left to the planner/model (ADR: no model in the engine). The flags
// feed ARTEX's existing findings + evidence model (db/finding_traffic
// baseline/proof roles).
package authz

// Cell is one (endpoint × identity) probe result in the matrix.
type Cell struct {
	Identity string
	Status   int
	BodyLen  int
	Body8    string // short fingerprint of the body (e.g. first bytes / hash) for equality
	Err      string // transport error; a non-empty Err means the cell carries no signal
	// ExchangeID is the capture id of this probe's recorded request, filled by the
	// caller (the agent tool) for evidence binding; the engine ignores it.
	ExchangeID string
}

// Flags are the deterministic structural signals of a possible access-control
// flaw for an attacker cell versus the baseline (owner) cell.
type Flags struct {
	// CrossPrincipal2xx: the attacker got a 2xx on a resource the owner also owns
	// (owner 2xx) — it reached a protected resource it should not have.
	CrossPrincipal2xx bool
	// SameOnProtected: the attacker got the SAME response as the owner on a
	// protected resource — "same on a protected resource is itself a finding".
	SameOnProtected bool
}

// Any reports whether any flag fired.
func (f Flags) Any() bool { return f.CrossPrincipal2xx || f.SameOnProtected }

func is2xx(status int) bool { return status >= 200 && status < 300 }

// Compare computes the structural flags for an attacker cell against the baseline
// (owner) cell. It is deterministic and conservative: a transport error on either
// side, or a baseline that is not a 2xx (not an owned/protected resource), yields
// no flags. Public-endpoint noise (owner-anon also 2xx) is filtered by the caller
// before calling Compare (see Noisy).
func Compare(baseline, attacker Cell) Flags {
	var f Flags
	if baseline.Err != "" || attacker.Err != "" {
		return f
	}
	if !is2xx(baseline.Status) {
		return f // the owner does not actually hold this resource; nothing to prove
	}
	if is2xx(attacker.Status) {
		f.CrossPrincipal2xx = true
		if attacker.Status == baseline.Status && attacker.BodyLen == baseline.BodyLen && attacker.Body8 == baseline.Body8 {
			f.SameOnProtected = true
		}
	}
	return f
}

// Noisy reports whether a baseline endpoint is public/noise and should be
// excluded from the matrix: an anonymous identity (no session) already gets a
// 2xx with the same body, so any "attacker 2xx" is expected, not a flaw. control
// is the anonymous cell for the same request; a zero (unprobed) control never
// marks an endpoint noisy.
func Noisy(baseline, control Cell) bool {
	if control.Err != "" || control.Status == 0 {
		return false
	}
	return is2xx(control.Status) && control.BodyLen == baseline.BodyLen && control.Body8 == baseline.Body8
}
