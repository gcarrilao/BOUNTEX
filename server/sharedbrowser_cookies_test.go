package server

import "testing"

func TestCookieHostOnly(t *testing.T) {
	cases := map[string]string{
		"https://api.example.com/path": "api.example.com",
		"http://api.example.com:8080":  "api.example.com",
		"api.example.com":              "api.example.com",
		"API.Example.com:443/x":        "api.example.com",
		"https://10.0.0.1:3000":        "10.0.0.1",
	}
	for in, want := range cases {
		if got := cookieHostOnly(in); got != want {
			t.Errorf("cookieHostOnly(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCookieDomainMatches(t *testing.T) {
	cases := []struct {
		cookieDomain, host string
		want               bool
	}{
		{"api.example.com", "api.example.com", true},
		{".example.com", "api.example.com", true},
		{"example.com", "api.example.com", true},
		{"example.com", "example.com", true},
		{"other.com", "api.example.com", false},
		{"xample.com", "api.example.com", false}, // suffix but not a dot-boundary
		{"", "api.example.com", false},
		{"example.com", "", false},
	}
	for _, c := range cases {
		if got := cookieDomainMatches(c.cookieDomain, c.host); got != c.want {
			t.Errorf("cookieDomainMatches(%q, %q) = %v, want %v", c.cookieDomain, c.host, got, c.want)
		}
	}
}
