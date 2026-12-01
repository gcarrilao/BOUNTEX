package authz

// Lead is a flagged matrix cell: a candidate access-control finding, with the
// baseline (owner) and attacker cells that produced it so the evidence pair
// (baseline request/response + proof request/response) can be bound to a finding.
type Lead struct {
	Attacker     string // the attacker identity handle
	Baseline     Cell
	AttackerCell Cell
	Flags        Flags
}

// Matrix probes one request as the baseline (owner) identity and each attacker
// identity and returns the flagged leads. controlID, when set, is an anonymous
// identity used only to drop public-endpoint noise. probe runs the request as
// one identity and returns its Cell; it is injected so the engine stays pure and
// testable (the agent tool supplies a probe backed by identity.SendAs).
//
// Deterministic given probe. No semantic judgement: a returned Lead is a
// candidate the planner/model still confirms.
func Matrix(baselineID string, attackerIDs []string, controlID string, probe func(identity string) Cell) []Lead {
	baseline := probe(baselineID)
	if baseline.Err != "" || !is2xx(baseline.Status) {
		return nil // the owner does not hold this resource; nothing to prove
	}
	var control Cell
	if controlID != "" {
		control = probe(controlID)
		if Noisy(baseline, control) {
			return nil // public endpoint: anon already sees it, so no flaw to find
		}
	}
	var leads []Lead
	for _, a := range attackerIDs {
		if a == baselineID || a == controlID {
			continue
		}
		atk := probe(a)
		if f := Compare(baseline, atk); f.Any() {
			leads = append(leads, Lead{Attacker: a, Baseline: baseline, AttackerCell: atk, Flags: f})
		}
	}
	return leads
}
