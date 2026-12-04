package server

import (
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

// rev.com: every page sends Segment's "Authorization: Basic <writeKey>" to
// api.bubo-bubo.rev.com. That public key must not become the session over the
// page's cookies; a Bearer token still wins over both.
func TestPickSessionPrefersBearerThenCookiesOverOtherAuthorization(t *testing.T) {
	pol, err := sandbox.NewEgressPolicy("t", []string{"rev.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	page := traffic.ExternalExchange{URL: "https://www.rev.com/account", RequestHeaders: map[string]string{"Cookie": "sess=abc"}}
	beacon := traffic.ExternalExchange{URL: "https://api.bubo-bubo.rev.com/v1/b", RequestHeaders: map[string]string{"Authorization": "Basic V0VteDQ3Og=="}}
	api := traffic.ExternalExchange{URL: "https://api.rev.com/me", RequestHeaders: map[string]string{"Authorization": "Bearer tok"}}

	pick, bearer := pickSession(pol, []traffic.ExternalExchange{page, beacon})
	if pick == nil || pick.origin != "https://www.rev.com" || pick.parts.Cookie == "" || bearer {
		t.Fatalf("cookies must win over a non-Bearer Authorization: %+v bearer=%v", pick, bearer)
	}
	pick, bearer = pickSession(pol, []traffic.ExternalExchange{api, page, beacon})
	if pick == nil || pick.origin != "https://api.rev.com" || !bearer {
		t.Fatalf("a Bearer token must win: %+v bearer=%v", pick, bearer)
	}
	pick, _ = pickSession(pol, []traffic.ExternalExchange{beacon})
	if pick == nil || pick.parts.Headers["Authorization"] == "" {
		t.Fatalf("a Basic-only site still records its Authorization: %+v", pick)
	}
}
