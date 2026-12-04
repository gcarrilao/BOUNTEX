package server

import (
	"encoding/json"
	"fmt"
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

	pick, rank := pickSession(pol, []traffic.ExternalExchange{page, beacon})
	if pick == nil || pick.origin != "https://www.rev.com" || pick.parts.Cookie == "" || rank != sessionCookie {
		t.Fatalf("cookies must win over a non-Bearer Authorization: %+v rank=%d", pick, rank)
	}
	pick, rank = pickSession(pol, []traffic.ExternalExchange{api, page, beacon})
	if pick == nil || pick.origin != "https://api.rev.com" || rank != sessionBearer {
		t.Fatalf("a Bearer token must win: %+v rank=%d", pick, rank)
	}
	pick, rank = pickSession(pol, []traffic.ExternalExchange{beacon})
	if pick == nil || pick.parts.Headers["Authorization"] == "" || rank != sessionOtherAuth {
		t.Fatalf("a Basic-only site still records its Authorization: %+v", pick)
	}
}

// The extension cuts batches every few requests: a batch holding only the
// analytics beacon, right after the page's cookies, must not replace them.
func TestProgramSessionKeepsCookiesOverLaterBeaconBatch(t *testing.T) {
	s, request := ingestServer(t)
	w := request("POST", "/api/companies", `{"name":"prog-beacon-`+t.Name()+`","scope":["*.beacon.example"]}`)
	if w.Code != 201 {
		t.Fatalf("company: %d %s", w.Code, w.Body)
	}
	var c map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &c)
	cid := int64(c["id"].(float64))
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM companies WHERE id=$1`, cid) })
	w = request("POST", fmt.Sprintf("/api/programs/%d/credentials", cid), `{"domain":"www.beacon.example","username":"a@x.example","password":"pw","note":"attacker"}`)
	var a map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &a)
	credID := int64(a["id"].(float64))
	ingest := func(u, h string) map[string]any {
		t.Helper()
		w := request("POST", "/api/traffic/ingest", fmt.Sprintf(`{"program":"%d","credential_id":%d,"exchanges":[{"method":"GET","url":"%s","status":200,"requestHeaders":%s,"responseHeaders":{}}]}`, cid, credID, u, h))
		if w.Code != 200 {
			t.Fatalf("ingest: %d %s", w.Code, w.Body)
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	ingest("https://www.beacon.example/account", `{"cookie":"sess=abc"}`)
	ingest("https://api.bubo.beacon.example/v1/b", `{"authorization":"Basic d3JpdGVrZXk6"}`)
	ids, err := s.m.pg.ProgramIdentities(cid)
	if err != nil || len(ids) != 1 || ids[0].Host != "https://www.beacon.example" || ids[0].Parts.Cookie != "sess=abc" {
		t.Fatalf("beacon batch replaced the cookie session: %+v err=%v", ids, err)
	}
}
