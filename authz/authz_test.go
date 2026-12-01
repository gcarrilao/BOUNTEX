package authz

import "testing"

func cell(status, length int, body8 string) Cell {
	return Cell{Status: status, BodyLen: length, Body8: body8}
}

func TestCompare(t *testing.T) {
	owner := cell(200, 100, "abcd1234")

	cases := []struct {
		name          string
		baseline, atk Cell
		wantCross     bool
		wantSame      bool
	}{
		{"attacker reaches protected resource (BOLA)", owner, cell(200, 90, "ffff0000"), true, false},
		{"attacker gets identical owner response", owner, cell(200, 100, "abcd1234"), true, true},
		{"attacker cleanly denied (403)", owner, cell(403, 12, "zzzz"), false, false},
		{"attacker 401", owner, cell(401, 0, ""), false, false},
		{"attacker 404", owner, cell(404, 20, "n0tf0und"), false, false},
		{"owner itself not 2xx (nothing to prove)", cell(403, 10, "x"), cell(200, 10, "x"), false, false},
		{"attacker transport error", owner, Cell{Err: "dial timeout"}, false, false},
		{"baseline transport error", Cell{Err: "boom"}, cell(200, 1, "a"), false, false},
	}
	for _, c := range cases {
		f := Compare(c.baseline, c.atk)
		if f.CrossPrincipal2xx != c.wantCross || f.SameOnProtected != c.wantSame {
			t.Errorf("%s: got cross=%v same=%v, want cross=%v same=%v", c.name, f.CrossPrincipal2xx, f.SameOnProtected, c.wantCross, c.wantSame)
		}
		if f.Any() != (c.wantCross || c.wantSame) {
			t.Errorf("%s: Any() mismatch", c.name)
		}
	}
}

func TestNoisy(t *testing.T) {
	baseline := cell(200, 100, "abcd1234")
	// anon sees the same 2xx body → public endpoint, noisy.
	if !Noisy(baseline, cell(200, 100, "abcd1234")) {
		t.Error("public endpoint (anon sees same 2xx) should be noisy")
	}
	// anon denied → not noisy (genuinely protected).
	if Noisy(baseline, cell(403, 10, "nope")) {
		t.Error("anon denied should not be noisy")
	}
	// anon 2xx but different body → not the same public resource.
	if Noisy(baseline, cell(200, 50, "other")) {
		t.Error("anon different body should not be noisy")
	}
	// unprobed control → never noisy.
	if Noisy(baseline, Cell{}) {
		t.Error("unprobed control should not mark noisy")
	}
}
