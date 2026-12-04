package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

// ingestServer wires a Server with a live traffic store, like
// trafficEvidenceServer but without the finding plumbing.
func ingestServer(t *testing.T) (*Server, func(method, path, body string) *httptest.ResponseRecorder) {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	m.traffic, err = traffic.Open(filepath.Join(m.dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.archiveWG.Wait()
	<-s.side.done
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
}

func TestTrafficIngestFlow(t *testing.T) {
	s, request := ingestServer(t)

	body := fmt.Sprintf(`{"exchanges":[
		{"method":"POST","url":"https://api.example.com/v1/login","status":200,
		 "requestHeaders":{"content-type":"application/json"},"requestBody":"{\"u\":\"u1\"}",
		 "responseHeaders":{"content-type":"application/json"},"responseBody":"{\"token\":\"t\"}"},
		{"method":"GET","url":"https://api.example.com/v1/profile","status":200,
		 "requestHeaders":{},"requestBody":"",
		 "responseHeaders":{},"responseBody":"{\"name\":\"n\"}"}
	]}`)
	w := request("POST", "/api/traffic/ingest", body)
	if w.Code != 200 {
		t.Fatalf("ingest status = %d, body = %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), `"ingested":2`) || !strings.Contains(w.Body.String(), `"failed":0`) {
		t.Fatalf("unexpected counts: %s", w.Body)
	}

	// Both entries are visible on the normal traffic API, like proxy traffic.
	w = request("GET", "/api/traffic", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "api.example.com") {
		t.Fatalf("traffic page after ingest: %d %s", w.Code, w.Body)
	}

	// One bad URL among good ones: the batch reports per-entry failure.
	mixed := `{"exchanges":[
		{"method":"GET","url":"https://good.example.com/ok","status":200,"responseBody":"ok"},
		{"method":"GET","url":"::::","status":200,"responseBody":"bad"}
	]}`
	w = request("POST", "/api/traffic/ingest", mixed)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ingested":1`) || !strings.Contains(w.Body.String(), `"failed":1`) {
		t.Fatalf("mixed batch: %d %s", w.Code, w.Body)
	}

	// Guards: empty batch, oversized batch, oversized body truncation.
	if w = request("POST", "/api/traffic/ingest", `{"exchanges":[]}`); w.Code != 400 {
		t.Fatalf("empty batch status = %d", w.Code)
	}
	big := `{"exchanges":[` + strings.Repeat(`{"method":"GET","url":"https://x.example.com/"},`, maxIngestBatch) + `{}]}`
	if w = request("POST", "/api/traffic/ingest", big); w.Code != 400 {
		t.Fatalf("oversized batch status = %d", w.Code)
	}
	trunc := `{"exchanges":[{"method":"GET","url":"https://big.example.com/","status":200,"responseBody":"` + strings.Repeat("x", maxIngestBodySize+1024) + `"}]}`
	w = request("POST", "/api/traffic/ingest", trunc)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ingested":1`) {
		t.Fatalf("truncating batch: %d %s", w.Code, w.Body)
	}
	if n, _ := s.m.Traffic().Count(); n != 4 { // 2 + 1 + 1
		t.Fatalf("final count = %d, want 4", n)
	}
}

func TestTrafficIngestRequiresAuth(t *testing.T) {
	s, _ := ingestServer(t)
	r := httptest.NewRequest("POST", "/api/traffic/ingest", strings.NewReader(`{"exchanges":[]}`))
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("unauthenticated ingest status = %d, want 401", w.Code)
	}
}

// With task and identity, the batch is attributed to the task and the
// operator's in-scope session becomes the task identity: a bearer request wins
// over page loads, out-of-scope hosts are ignored, cookies merge across
// batches, and a cookie-only batch does not replace an API identity.
func TestTrafficIngestIdentity(t *testing.T) {
	s, request := ingestServer(t)
	w := request("POST", "/api/tasks", `{"name":"ext","description":"ext","goal":"Probe the lab target at https://app.lab.example for access control issues and record evidence.","target_gate":false}`)
	if w.Code != 200 && w.Code != 201 {
		t.Fatalf("create task: %d %s", w.Code, w.Body)
	}
	var created struct {
		Task struct {
			ID string `json:"id"`
		} `json:"task"`
		ID string `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	id := created.Task.ID
	if id == "" {
		id = created.ID
	}
	if id == "" {
		t.Fatalf("no task id in %s", w.Body)
	}
	_ = request("POST", "/api/tasks/"+id+"/control", `{"action":"pause"}`)
	if w := request("POST", "/api/tasks/"+id+"/scope", `{"kind":"root_domain","value":"lab.example"}`); w.Code >= 300 {
		t.Fatalf("scope: %d %s", w.Code, w.Body)
	}

	batch := func(identity string, exs ...string) map[string]any {
		t.Helper()
		w := request("POST", "/api/traffic/ingest", `{"task":"`+id+`","identity":"`+identity+`","exchanges":[`+strings.Join(exs, ",")+`]}`)
		if w.Code != 200 {
			t.Fatalf("ingest: %d %s", w.Code, w.Body)
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	ex := func(u, reqH, respH string) string {
		return `{"method":"GET","url":"` + u + `","status":200,"requestHeaders":` + reqH + `,"responseHeaders":` + respH + `}`
	}
	out := batch("attacker",
		ex("https://app.lab.example/", `{"cookie":"sid=1; theme=dark"}`, `{}`),
		ex("https://api.lab.example/v2/me", `{"authorization":"Bearer tok-A","cookie":"sid=1"}`, `{}`),
		ex("https://www.google-analytics.com/collect", `{"cookie":"_ga=evil","authorization":"Bearer not-ours"}`, `{}`),
	)
	got, _ := out["identity"].(map[string]any)
	if got["host"] != "https://api.lab.example" || got["auth"] != "bearer" {
		t.Fatalf("identity: %v", out)
	}
	tid, _ := parseTaskID(id)
	ident, err := s.m.pg.Identity(tid, "attacker")
	if err != nil || ident.Parts.Bearer != "tok-A" || ident.Source != "user" {
		t.Fatalf("stored identity: %+v %v", ident, err)
	}
	// A later API call adds a cookie; the bearer refreshes and the jar merges.
	batch("attacker", ex("https://api.lab.example/v2/orders", `{"authorization":"Bearer tok-A2","cookie":"csrf=9"}`, `{"set-cookie":"sid=2; Path=/\nlang=es; Path=/"}`))
	ident, _ = s.m.pg.Identity(tid, "attacker")
	if ident.Parts.Bearer != "tok-A2" || !strings.Contains(ident.Parts.Cookie, "sid=2") || !strings.Contains(ident.Parts.Cookie, "csrf=9") || !strings.Contains(ident.Parts.Cookie, "lang=es") {
		t.Fatalf("merged identity: %+v", ident.Parts)
	}
	// Page loads with cookies only do not replace the API identity.
	if out := batch("attacker", ex("https://app.lab.example/home", `{"cookie":"sid=3"}`, `{}`)); out["identity"] != nil {
		t.Fatalf("cookie-only batch replaced the identity: %v", out)
	}
	// The exchanges carry the task.
	if _, n, _ := s.m.Traffic().Page(traffic.PageQuery{TaskID: id, RespMin: -1, RespMax: -1}, 0, 50); n != 5 {
		t.Fatalf("task %s has %d exchanges, want 5", id, n)
	}
	// identity without task is refused; an unknown task is 404.
	if w := request("POST", "/api/traffic/ingest", `{"identity":"x","exchanges":[`+ex("https://app.lab.example/", `{}`, `{}`)+`]}`); w.Code != 400 {
		t.Fatalf("identity without task: %d", w.Code)
	}
	if w := request("POST", "/api/traffic/ingest", `{"task":"999999","exchanges":[`+ex("https://app.lab.example/", `{}`, `{}`)+`]}`); w.Code != 404 {
		t.Fatalf("unknown task: %d", w.Code)
	}

	// By test account: the identity is named after the account's role and
	// linked to it; the extension context shows it next to the account.
	w = request("POST", "/api/tasks/"+id+"/credentials", `{"domain":"app.lab.example","username":"victim@lab.example","password":"pw","note":"victim"}`)
	if w.Code != 201 {
		t.Fatalf("add credential: %d %s", w.Code, w.Body)
	}
	var cred struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &cred)
	w = request("POST", "/api/traffic/ingest", fmt.Sprintf(`{"task":"%s","credential_id":%d,"exchanges":[%s]}`, id, cred.ID,
		ex("https://api.lab.example/v2/me", `{"authorization":"Bearer tok-V"}`, `{}`)))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"name":"victim"`) {
		t.Fatalf("ingest by account: %d %s", w.Code, w.Body)
	}
	ident, err = s.m.pg.Identity(tid, "victim")
	if err != nil || ident.CredentialID == nil || *ident.CredentialID != cred.ID || ident.Parts.Bearer != "tok-V" {
		t.Fatalf("account identity: %+v %v", ident, err)
	}
	if w := request("POST", "/api/traffic/ingest", fmt.Sprintf(`{"task":"%s","credential_id":%d,"exchanges":[%s]}`, id, 987654,
		ex("https://api.lab.example/v2/me", `{}`, `{}`))); w.Code != 400 {
		t.Fatalf("foreign account: %d", w.Code)
	}
	w = request("GET", "/api/ext/context?url=https%3A%2F%2Fapi.lab.example%2Fv2%2Fme", "")
	var ctx struct {
		Task  string `json:"task"`
		Tasks []struct {
			ID      string `json:"id"`
			InScope bool   `json:"in_scope"`
		} `json:"tasks"`
		Accounts []struct {
			ID       int64          `json:"id"`
			Password string         `json:"password"`
			Identity map[string]any `json:"identity"`
		} `json:"accounts"`
		Others []map[string]any `json:"other_identities"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &ctx) != nil {
		t.Fatalf("context: %d %s", w.Code, w.Body)
	}
	if ctx.Task != id || len(ctx.Accounts) != 1 || ctx.Accounts[0].Identity["name"] != "victim" || ctx.Accounts[0].Password == "pw" {
		t.Fatalf("context: %s", w.Body)
	}
	if len(ctx.Others) != 1 || ctx.Others[0]["name"] != "attacker" {
		t.Fatalf("unlinked identities: %v", ctx.Others)
	}
	w = request("GET", "/api/ext/context?url=https%3A%2F%2Fexample.org%2F", "")
	if !strings.Contains(w.Body.String(), `"task":""`) {
		t.Fatalf("out-of-scope tab selected a task: %s", w.Body)
	}
}
