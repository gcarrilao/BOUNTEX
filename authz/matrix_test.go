package authz

import (
	"sort"
	"testing"
)

func TestMatrix(t *testing.T) {
	// owner holds the resource (200); attacker "evil" reaches it (BOLA);
	// attacker "peer" is denied (403); anon control is denied (not noisy).
	cells := map[string]Cell{
		"owner": cell(200, 100, "ownerbody"),
		"evil":  cell(200, 95, "leakbody"),
		"peer":  cell(403, 10, "denied"),
		"anon":  cell(403, 10, "denied"),
	}
	probe := func(id string) Cell { return cells[id] }

	leads := Matrix("owner", []string{"evil", "peer"}, "anon", probe)
	if len(leads) != 1 {
		t.Fatalf("want 1 lead, got %d", len(leads))
	}
	if leads[0].Attacker != "evil" || !leads[0].Flags.CrossPrincipal2xx {
		t.Errorf("unexpected lead: %+v", leads[0])
	}
}

func TestMatrixPublicEndpointFiltered(t *testing.T) {
	// anon sees the same 2xx as owner → public endpoint, every attacker is noise.
	cells := map[string]Cell{
		"owner": cell(200, 50, "same"),
		"evil":  cell(200, 50, "same"),
		"anon":  cell(200, 50, "same"),
	}
	leads := Matrix("owner", []string{"evil"}, "anon", func(id string) Cell { return cells[id] })
	if len(leads) != 0 {
		t.Errorf("public endpoint should yield no leads, got %d", len(leads))
	}
}

func TestMatrixOwnerNotHolding(t *testing.T) {
	// owner itself gets 404 → nothing to prove, no matrix.
	cells := map[string]Cell{
		"owner": cell(404, 0, ""),
		"evil":  cell(200, 10, "x"),
	}
	leads := Matrix("owner", []string{"evil"}, "", func(id string) Cell { return cells[id] })
	if len(leads) != 0 {
		t.Errorf("owner not holding → no leads, got %d", len(leads))
	}
}

func TestMatrixSkipsSelfAndControl(t *testing.T) {
	probed := map[string]int{}
	cells := map[string]Cell{"owner": cell(200, 1, "a"), "anon": cell(403, 1, "d")}
	probe := func(id string) Cell { probed[id]++; return cells[id] }
	// baseline and control among attackers must not be re-probed as attackers.
	_ = Matrix("owner", []string{"owner", "anon"}, "anon", probe)
	keys := make([]string, 0, len(probed))
	for k := range probed {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// owner probed once (baseline), anon once (control); neither re-probed as attacker.
	if probed["owner"] != 1 || probed["anon"] != 1 {
		t.Errorf("self/control should not be re-probed as attackers: %v", probed)
	}
}
