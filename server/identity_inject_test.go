package server

import "testing"

func TestSameSite(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"www.rev.com", "www.rev.com", true},
		{"api.rev.com", "www.rev.com", true},
		{"www.rev.ai", "www.rev.com", false},
		{"evil.github.io", "app.github.io", false},
		{"", "www.rev.com", false},
	} {
		if got := sameSite(c.a, c.b); got != c.want {
			t.Errorf("sameSite(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
