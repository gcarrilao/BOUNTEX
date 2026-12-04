package server

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A program holds what its tasks inherit: rules become constraints, accounts
// task credentials, the recorded session a task identity, the required header
// goes on in-scope requests, and out-of-scope assets reach the egress scope.
// Changes to the program reach its live tasks.
func TestProgramFlow(t *testing.T) {
	s, request := ingestServer(t)
	must := func(method, path, body string, want int) map[string]any {
		t.Helper()
		w := request(method, path, body)
		if w.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	name := fmt.Sprintf("prog-%d", len(t.Name())*7919)
	created := must("POST", "/api/companies", `{"name":"`+name+`","scope":["app.lab.example","api.lab.example"]}`, 201)
	cid := int64(created["id"].(float64))
	base := fmt.Sprintf("/api/programs/%d", cid)
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM companies WHERE id=$1`, cid) })

	must("PUT", base+"/rules", `{"oos_vulns":["Self-XSS"," self-xss ","Clickjacking"],"rules":["Do not complete payments"],"headers":{"X-HackerOne-Research":"me","Bad Header":"x"},"notes":"Shop with buyer and seller roles"}`, 200)
	ex := must("POST", base+"/exclusions", `{"entries":["legacy.app.lab.example","App store id 12345"]}`, 200)
	if ex["added"].(float64) != 1 || len(ex["not_a_host"].([]any)) != 1 {
		t.Fatalf("exclusions: %v", ex)
	}
	acct := must("POST", base+"/credentials", `{"domain":"app.lab.example","username":"victim@lab.example","password":"pw","note":"victim"}`, 201)
	credID := int64(acct["id"].(float64))

	// The operator records the victim session for the program.
	exch := func(u, reqH string) string {
		return `{"method":"GET","url":"` + u + `","status":200,"requestHeaders":` + reqH + `,"responseHeaders":{}}`
	}
	out := must("POST", "/api/traffic/ingest", fmt.Sprintf(`{"program":"%d","credential_id":%d,"exchanges":[%s,%s]}`, cid, credID,
		exch("https://api.lab.example/v2/me", `{"authorization":"Bearer tok-V1"}`),
		exch("https://legacy.app.lab.example/x", `{"authorization":"Bearer not-in-scope"}`)), 200)
	if id, _ := out["identity"].(map[string]any); id["name"] != "victim" || id["auth"] != "bearer" {
		t.Fatalf("program session: %v", out)
	}
	ctx := must("GET", "/api/ext/context?url=https%3A%2F%2Fapi.lab.example%2Fv2", "", 200)
	if ctx["program"] != fmt.Sprint(cid) {
		t.Fatalf("context did not select the program: %v", ctx)
	}

	// Launch a task from the program.
	task := must("POST", base+"/tasks", `{"name":"authz","goal":"Test access control between the buyer and seller accounts on https://api.lab.example: success is reading or changing another account data."}`, 201)
	tidStr := fmt.Sprint(task["id"])
	_ = request("POST", "/api/tasks/"+tidStr+"/control", `{"action":"pause"}`)
	tk, ok := s.m.Task(tidStr)
	if !ok {
		t.Fatalf("task %s not found", tidStr)
	}
	tid, _ := parseTaskID(tidStr)
	cons, _ := tk.Store.ListConstraints()
	var texts []string
	for _, c := range cons {
		if strings.HasPrefix(c.Origin, programOrigin) {
			texts = append(texts, c.Kind+": "+c.Text)
		}
	}
	joined := strings.Join(texts, "\n")
	for _, want := range []string{"Self-XSS", "Clickjacking", "Do not complete payments", "X-HackerOne-Research", "buyer and seller roles"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("constraint %q missing:\n%s", want, joined)
		}
	}
	if strings.Count(strings.ToLower(joined), "self-xss") != 1 || strings.Contains(joined, "Bad Header") {
		t.Fatalf("rules not normalized:\n%s", joined)
	}
	creds, _ := s.m.pg.TaskCredentials(tid)
	if len(creds) != 1 || creds[0].Username != "victim@lab.example" || creds[0].Password != "pw" {
		t.Fatalf("task credentials: %+v", creds)
	}
	ident, err := s.m.pg.Identity(tid, "victim")
	if err != nil || ident.Parts.Bearer != "tok-V1" || ident.CredentialID == nil || *ident.CredentialID != creds[0].ID {
		t.Fatalf("task identity: %+v %v", ident, err)
	}
	info := taskSandboxRunInfo(s.m.pg, "", tidStr)
	if !slices.Contains(info.ScopeDomains, "!legacy.app.lab.example") || !slices.Contains(info.ScopeDomains, "api.lab.example") {
		t.Fatalf("egress scope: %v", info.ScopeDomains)
	}
	if h := s.programHeadersFor(tidStr, "api.lab.example"); h["X-HackerOne-Research"] != "me" {
		t.Fatalf("headers in scope: %v", h)
	}
	if h := s.programHeadersFor(tidStr, "legacy.app.lab.example"); h != nil {
		t.Fatalf("headers sent out of scope: %v", h)
	}

	// Program changes reach the live task.
	must("PUT", base+"/rules", `{"oos_vulns":["Rate limiting"],"rules":[],"headers":{},"notes":""}`, 200)
	cons, _ = tk.Store.ListConstraints()
	texts = texts[:0]
	for _, c := range cons {
		if strings.HasPrefix(c.Origin, programOrigin) {
			texts = append(texts, c.Text)
		}
	}
	if len(texts) != 1 || !strings.Contains(texts[0], "Rate limiting") {
		t.Fatalf("synced constraints: %v", texts)
	}
	must("POST", "/api/traffic/ingest", fmt.Sprintf(`{"program":"%d","credential_id":%d,"exchanges":[%s]}`, cid, credID,
		exch("https://api.lab.example/v2/me", `{"authorization":"Bearer tok-V2"}`)), 200)
	if ident, _ = s.m.pg.Identity(tid, "victim"); ident.Parts.Bearer != "tok-V2" {
		t.Fatalf("re-recorded session did not reach the task: %+v", ident.Parts)
	}
	got := must("GET", base, "", 200)
	if len(got["tasks"].([]any)) != 1 || len(got["accounts"].([]any)) != 1 {
		t.Fatalf("program view: %v", got)
	}
}
