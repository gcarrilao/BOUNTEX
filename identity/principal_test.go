package identity

import (
	"encoding/base64"
	"errors"
	"testing"
)

// makeJWT builds an unsigned-looking JWT (header.payload.sig); ParseUnverified
// never checks the signature, so "sig" as the third segment is fine.
func makeJWT(payload string) string {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	return enc(`{"alg":"none","typ":"JWT"}`) + "." + enc(payload) + ".sig"
}

func TestExtractJWTClaim(t *testing.T) {
	tok := makeJWT(`{"sub":1001,"role":"admin","org":{"id":42,"tier":"pro"}}`)

	cases := []struct {
		claim, want string
	}{
		{"sub", "1001"},     // JSON number → integer string
		{"role", "admin"},   // scalar string
		{"org.id", "42"},    // nested number
		{"org.tier", "pro"}, // nested string
	}
	for _, c := range cases {
		got, err := ExtractJWTClaim(tok, c.claim)
		if err != nil {
			t.Errorf("claim %q: unexpected err %v", c.claim, err)
			continue
		}
		if got != c.want {
			t.Errorf("claim %q = %q, want %q", c.claim, got, c.want)
		}
	}

	// "Bearer " prefix is tolerated.
	if got, err := ExtractJWTClaim("Bearer "+tok, "role"); err != nil || got != "admin" {
		t.Errorf("Bearer-prefixed: got %q err %v", got, err)
	}

	// Missing claim / missing nested path.
	if _, err := ExtractJWTClaim(tok, "nope"); !errors.Is(err, ErrClaimNotFound) {
		t.Errorf("missing claim: want ErrClaimNotFound, got %v", err)
	}
	if _, err := ExtractJWTClaim(tok, "org.missing"); !errors.Is(err, ErrClaimNotFound) {
		t.Errorf("missing nested claim: want ErrClaimNotFound, got %v", err)
	}

	// Garbage / empty.
	if _, err := ExtractJWTClaim("not-a-jwt", "sub"); err == nil {
		t.Error("garbage token should error")
	}
	if _, err := ExtractJWTClaim("", "sub"); err == nil {
		t.Error("empty token should error")
	}
}
