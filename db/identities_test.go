package db

import (
	"database/sql"
	"errors"
	"testing"
)

// TestIdentityRoundTrip exercises the P0 identities repo against the live dev PG
// (skips if unreachable): upsert → read-back decrypts, DB column is sealed,
// upsert is in-place, live/delete are task-scoped.
func TestIdentityRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	task, err := d.CreateTask("identities test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	in := IdentityInput{
		Name:          "owner",
		Host:          "https://api.example.com/",
		Parts:         IdentityParts{Cookie: "sid=abc123", Bearer: "jwt.tok.sig", Headers: map[string]string{"X-Org": "42"}},
		PrincipalKind: "jwt_claim",
		PrincipalKey:  "sub:1001",
		AuthCheck:     &AuthCheck{URL: "https://api.example.com/me", Status: 200, Expr: "\"id\":1001"},
		Source:        "agent",
		Note:          "minted from login capture",
	}
	got, err := d.UpsertIdentity(task.ID, in)
	if err != nil {
		t.Fatalf("UpsertIdentity: %v", err)
	}
	if got.Host != "https://api.example.com" { // trailing slash trimmed
		t.Errorf("host = %q, want trimmed", got.Host)
	}
	if got.Parts.Cookie != "sid=abc123" || got.Parts.Bearer != "jwt.tok.sig" || got.Parts.Headers["X-Org"] != "42" {
		t.Errorf("parts not round-tripped: %+v", got.Parts)
	}
	if got.AuthCheck == nil || got.AuthCheck.Status != 200 {
		t.Errorf("auth_check not round-tripped: %+v", got.AuthCheck)
	}
	if !got.Live {
		t.Error("new identity should default live=true")
	}

	// Parts are ciphertext at rest.
	var raw string
	if err := d.QueryRow(`SELECT parts FROM identities WHERE id = $1`, got.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(raw) {
		t.Errorf("parts stored in clear: %q", raw)
	}

	// Upsert on (task, name) is in-place: no second row, host updated.
	if _, err := d.UpsertIdentity(task.ID, IdentityInput{Name: "owner", Host: "https://api.example.com/v2"}); err != nil {
		t.Fatal(err)
	}
	list, err := d.Identities(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("want 1 identity after re-upsert, got %d", len(list))
	}
	if list[0].Host != "https://api.example.com/v2" {
		t.Errorf("host not updated on upsert: %q", list[0].Host)
	}
	if list[0].Note != "minted from login capture" {
		t.Errorf("empty note on upsert should keep prior note, got %q", list[0].Note)
	}

	// SetIdentityLive.
	if err := d.SetIdentityLive(task.ID, "owner", false); err != nil {
		t.Fatal(err)
	}
	one, err := d.Identity(task.ID, "owner")
	if err != nil {
		t.Fatal(err)
	}
	if one.Live {
		t.Error("identity should be live=false after SetIdentityLive(false)")
	}

	// Delete is task-scoped: a wrong task id does not delete.
	if err := d.DeleteIdentity(task.ID+999999, got.ID); err == nil {
		t.Error("delete across tasks should fail")
	}
	if err := d.DeleteIdentity(task.ID, got.ID); err != nil {
		t.Fatalf("DeleteIdentity: %v", err)
	}
	if _, err := d.Identity(task.ID, "owner"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("want sql.ErrNoRows after delete, got %v", err)
	}
}

// TestIdentityInputValidation covers normalize()'s required-field and
// principal-kind handling without needing a DB.
func TestIdentityInputValidation(t *testing.T) {
	if _, err := (IdentityInput{Name: "", Host: "https://x"}).normalize(); !errors.Is(err, ErrIdentityInvalid) {
		t.Error("empty name should be invalid")
	}
	if _, err := (IdentityInput{Name: "a", Host: ""}).normalize(); !errors.Is(err, ErrIdentityInvalid) {
		t.Error("empty host should be invalid")
	}
	norm, err := (IdentityInput{Name: "a", Host: "https://x", PrincipalKind: "bogus", Source: "weird"}).normalize()
	if err != nil {
		t.Fatal(err)
	}
	if norm.PrincipalKind != "" {
		t.Errorf("unknown principal_kind should clear, got %q", norm.PrincipalKind)
	}
	if norm.Source != "user" {
		t.Errorf("unknown source should default to user, got %q", norm.Source)
	}
}
