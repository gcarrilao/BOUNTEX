package db

import "testing"

// TestTargetGateDefaultOffEnv covers the ARTEX_TARGET_GATE_DEFAULT parsing: the
// instance-level override that makes scoped tasks default to no target gate.
func TestTargetGateDefaultOffEnv(t *testing.T) {
	cases := []struct {
		val  string
		want bool
	}{
		{"off", true}, {"0", true}, {"false", true}, {"no", true},
		{"OFF", true}, {" off ", true},
		{"on", false}, {"1", false}, {"true", false}, {"", false}, {"garbage", false},
	}
	for _, c := range cases {
		t.Setenv("ARTEX_TARGET_GATE_DEFAULT", c.val)
		if got := targetGateDefaultOff(); got != c.want {
			t.Errorf("targetGateDefaultOff(%q) = %v, want %v", c.val, got, c.want)
		}
	}
}

// TestTargetGateDefaultOffCreate proves that with ARTEX_TARGET_GATE_DEFAULT=off a
// scoped task whose gate is unspecified is created ungated and marked as a
// deliberate opt-out, while an explicit target_gate and the unset default are
// unaffected.
func TestTargetGateDefaultOffCreate(t *testing.T) {
	dsn := scratchDSN(t, "tg_default_off")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer d.Close()

	coID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Default Gate Corp", "", []ScopeInput{{Kind: "domain", Value: "dgc.example.com"}}, "test")
	if err != nil {
		t.Fatalf("create company: %v", err)
	}

	gateOf := func(id int64) (gate, optOut bool) {
		t.Helper()
		if err := d.QueryRow(`SELECT target_gate, target_gate_opt_out FROM tasks WHERE id=$1`, id).Scan(&gate, &optOut); err != nil {
			t.Fatalf("read gate of %d: %v", id, err)
		}
		return
	}

	// Default unset: scoped task stays gated (historical behaviour).
	t.Setenv("ARTEX_TARGET_GATE_DEFAULT", "")
	tOn, err := d.CreateTaskWithOptions("scoped-default", "goal", TaskCreateOptions{CompanyIDs: []int64{coID}})
	if err != nil {
		t.Fatalf("create scoped-default: %v", err)
	}
	if g, o := gateOf(tOn.ID); !g || o {
		t.Errorf("default unset: got gate=%v optOut=%v, want true false", g, o)
	}

	// Default off: scoped task ungated and opted out.
	t.Setenv("ARTEX_TARGET_GATE_DEFAULT", "off")
	tOff, err := d.CreateTaskWithOptions("scoped-off", "goal", TaskCreateOptions{CompanyIDs: []int64{coID}})
	if err != nil {
		t.Fatalf("create scoped-off: %v", err)
	}
	if g, o := gateOf(tOff.ID); g || !o {
		t.Errorf("default off: got gate=%v optOut=%v, want false true", g, o)
	}

	// Explicit gate on wins over the off default.
	on := true
	tExplicit, err := d.CreateTaskWithOptions("scoped-explicit-on", "goal", TaskCreateOptions{CompanyIDs: []int64{coID}, TargetGate: &on})
	if err != nil {
		t.Fatalf("create scoped-explicit-on: %v", err)
	}
	if g, o := gateOf(tExplicit.ID); !g || o {
		t.Errorf("explicit on under off default: got gate=%v optOut=%v, want true false", g, o)
	}

	// Unscoped task is never gated, off default or not.
	tUnscoped, err := d.CreateTaskWithOptions("unscoped-off", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create unscoped-off: %v", err)
	}
	if g, o := gateOf(tUnscoped.ID); g || o {
		t.Errorf("unscoped under off default: got gate=%v optOut=%v, want false false", g, o)
	}
}
