package authz

import (
	"slices"
	"testing"
)

const ownerInvoice = `{"id":"inv_123","owner":{"email":"victim@example.com"},"amount":42,"ts":"2026-12-03T10:00:00Z"}`

func TestObserveOwnerMarkerOnDynamicBody(t *testing.T) {
	base := Probe{Identity: "owner", Status: 200, Body: ownerInvoice, ExchangeID: "1-0001"}
	// Same object, but a volatile timestamp changed: a hash comparison would miss it.
	atk := Probe{Identity: "attacker", Status: 200, Body: `{"id":"inv_123","owner":{"email":"victim@example.com"},"amount":42,"ts":"2026-12-03T10:00:01Z"}`, ExchangeID: "1-0002"}
	o := Observe(base, atk, Expect{OwnerMarkers: []string{"victim@example.com", "inv_123"}})

	if o.SameBody {
		t.Fatal("bodies differ by timestamp; SameBody must be false")
	}
	if !slices.Equal(o.OwnerMarkersFound, []string{"victim@example.com", "inv_123"}) {
		t.Fatalf("owner markers = %v", o.OwnerMarkersFound)
	}
	if o.Diff == nil || len(o.Diff.Changed) != 1 || o.Diff.Changed[0].Path != "ts" {
		t.Fatalf("diff = %+v, want only ts changed", o.Diff)
	}
	if o.Similarity < 0.7 || o.Similarity >= 1 {
		t.Fatalf("similarity = %v, want high but < 1", o.Similarity)
	}
	if o.ExchangeID != "1-0002" {
		t.Fatalf("exchange id not carried: %q", o.ExchangeID)
	}
}

func TestObserveOwnDataIsNotOwnerData(t *testing.T) {
	// /me-style endpoint: attacker gets 200 with ITS OWN data. No owner marker
	// appears, and the diff shows the identity fields changed.
	base := Probe{Status: 200, Body: `{"id":"u1","email":"victim@example.com"}`}
	atk := Probe{Identity: "attacker", Status: 200, Body: `{"id":"u2","email":"attacker@example.com"}`}
	o := Observe(base, atk, Expect{OwnerMarkers: []string{"victim@example.com"}})
	if len(o.OwnerMarkersFound) != 0 {
		t.Fatalf("own data reported owner markers: %v", o.OwnerMarkersFound)
	}
	if o.Similarity != 0 || len(o.Diff.Changed) != 2 {
		t.Fatalf("similarity=%v diff=%+v", o.Similarity, o.Diff)
	}
}

func TestObserveSoftDenial(t *testing.T) {
	base := Probe{Status: 200, Body: ownerInvoice}
	atk := Probe{Status: 200, Body: `{"success":false,"error":"not authorized"}`}
	o := Observe(base, atk, Expect{DenyMarkers: []string{"not authorized"}})
	if !o.SameStatus || !slices.Equal(o.DenyMarkersFound, []string{"not authorized"}) {
		t.Fatalf("soft denial not surfaced: %+v", o)
	}
	if o.Diff == nil || len(o.Diff.OnlyInBaseline) == 0 || len(o.Diff.OnlyHere) != 2 {
		t.Fatalf("diff = %+v", o.Diff)
	}
}

func TestObserveNonJSONAndErrors(t *testing.T) {
	base := Probe{Status: 200, Body: "<html>Invoice inv_123 for victim</html>"}
	same := Observe(base, Probe{Status: 200, Body: base.Body}, Expect{})
	if !same.SameBody || same.Similarity != 1 || same.Diff != nil {
		t.Fatalf("identical html: %+v", same)
	}
	denied := Observe(base, Probe{Status: 403, Body: "<html>Forbidden</html>"}, Expect{})
	if denied.SameStatus || denied.Similarity >= 0.5 {
		t.Fatalf("forbidden html: %+v", denied)
	}
	e := Observe(base, Probe{Identity: "x", Err: "scope: out of scope"}, Expect{OwnerMarkers: []string{"inv_123"}})
	if e.Err == "" || e.Excerpt != "" || len(e.OwnerMarkersFound) != 0 {
		t.Fatalf("error probe must carry no measurement: %+v", e)
	}
}

func TestDiffCapped(t *testing.T) {
	b, h := map[string]string{}, map[string]string{}
	for i := 0; i < 60; i++ {
		k := "k" + string(rune('A'+i%26)) + string(rune('a'+i/26))
		b[k], h[k] = "1", "2"
	}
	d, sim := diffLeaves(b, h)
	if len(d.Changed) != maxDiffItems || !d.Capped || sim != 0 {
		t.Fatalf("changed=%d capped=%v sim=%v", len(d.Changed), d.Capped, sim)
	}
}
