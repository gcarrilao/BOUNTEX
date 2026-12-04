package server

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/golang-jwt/jwt/v5"
)

func TestIdentityNameFor(t *testing.T) {
	two := int64(2)
	idents := []db.Identity{
		{Name: "attacker", CredentialID: &two},
		{Name: "victim"}, // an agent's unlinked identity: adopted
	}
	cases := []struct {
		c    db.TaskCredential
		want string
	}{
		{db.TaskCredential{ID: 1, Note: "Attacker", Username: "a@x.io"}, "attacker-2"},
		{db.TaskCredential{ID: 2, Note: "attacker"}, "attacker"},
		{db.TaskCredential{ID: 3, Note: "victim"}, "victim"},
		{db.TaskCredential{ID: 4, Username: "Bob.Smith@x.io"}, "bob-smith"},
		{db.TaskCredential{ID: 5, Note: "a very long free-text note about this account", Username: "carol@x.io"}, "carol"},
		{db.TaskCredential{ID: 6, Username: "@@"}, "account-6"},
	}
	for _, c := range cases {
		if got := identityNameFor(c.c, idents); got != c.want {
			t.Errorf("identityNameFor(%+v) = %q, want %q", c.c, got, c.want)
		}
	}
}

func TestSessionExpiry(t *testing.T) {
	mk := func(exp time.Time) string {
		s, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(exp)}).SignedString([]byte("k"))
		return s
	}
	soon, later := time.Now().Add(time.Hour).Truncate(time.Second), time.Now().Add(48*time.Hour)
	if sessionExpiry(db.IdentityParts{Cookie: "a=b"}) != nil {
		t.Fatal("expiry without a JWT")
	}
	got := sessionExpiry(db.IdentityParts{Bearer: mk(later), Cookie: "sid=x; jwt=" + mk(soon)})
	if got == nil || !got.Equal(soon) {
		t.Fatalf("expiry = %v, want %v", got, soon)
	}
}
