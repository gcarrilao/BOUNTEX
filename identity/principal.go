package identity

import (
	"errors"
	"fmt"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// ErrClaimNotFound marks a JWT that parsed but lacks the requested claim.
var ErrClaimNotFound = errors.New("claim not found")

// ExtractJWTClaim decodes a JWT WITHOUT verifying its signature — we are reading
// the token to learn which account/role it represents, not trusting it — and
// returns the named claim as a string. `claim` may be a dot path into nested
// objects (e.g. "realm_access.roles" returns the stringified value). A leading
// "Bearer " prefix is tolerated.
//
// Nothing is sent; this is a pure local decode, so it is safe to run on any
// captured token.
func ExtractJWTClaim(token, claim string) (string, error) {
	token = strings.TrimSpace(token)
	token = strings.TrimPrefix(token, "Bearer ")
	token = strings.TrimPrefix(token, "bearer ")
	if token == "" {
		return "", errors.New("empty token")
	}
	claim = strings.TrimSpace(claim)
	if claim == "" {
		return "", errors.New("empty claim path")
	}
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil {
		return "", fmt.Errorf("parse jwt: %w", err)
	}
	var cur any = map[string]any(claims)
	for _, seg := range strings.Split(claim, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", ErrClaimNotFound
		}
		cur, ok = m[seg]
		if !ok {
			return "", ErrClaimNotFound
		}
	}
	return stringify(cur), nil
}

// stringify renders a decoded claim value compactly: scalars as-is, everything
// else via fmt (good enough for a principal key, which is an identifier, not a
// document).
func stringify(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		// JSON numbers decode as float64; render integers without a trailing .0.
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return fmt.Sprintf("%g", t)
	case bool:
		return fmt.Sprintf("%t", t)
	default:
		return fmt.Sprintf("%v", t)
	}
}
