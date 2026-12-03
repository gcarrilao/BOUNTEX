package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestLatestOperatorQuestion(t *testing.T) {
	items := []any{
		map[string]any{"seq": float64(3), "kind": "user", "worker": "w1", "summary": "OPERATOR INPUT REQUESTED: old question"},
		map[string]any{"seq": float64(9), "kind": "user", "worker": "w2", "summary": "OPERATOR INPUT REQUESTED: is 172.21.0.2 in scope? (this intent is pausing; reply here to resume it with your answer)"},
		map[string]any{"seq": float64(12), "kind": "tool_use", "summary": "OPERATOR INPUT REQUESTED: not a user row"},
		map[string]any{"seq": float64(13), "kind": "user", "summary": "operator reply"},
	}
	text, worker, ok := latestOperatorQuestion(items)
	if !ok || text != "is 172.21.0.2 in scope?" || worker != "w2" {
		t.Fatalf("got %q %q %v", text, worker, ok)
	}
	if _, _, ok := latestOperatorQuestion(nil); ok {
		t.Fatal("no question expected")
	}
}

func TestAsSliceTypedRows(t *testing.T) {
	rows := []map[string]any{{"id": "82"}}
	if got := asSlice(map[string]any{"intents": rows}["intents"]); len(got) != 1 || asMap(got[0])["id"] != "82" {
		t.Fatalf("typed rows lost: %v", got)
	}
}

func TestMCPDispatchProtocol(t *testing.T) {
	s := &Server{}
	noAPI := func(context.Context, string, string, url.Values, any) (int, any, error) {
		return 500, nil, nil
	}
	call := func(body string) (mcpResponse, bool) {
		var m mcpRequest
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatal(err)
		}
		return s.mcpDispatch(context.Background(), mcpAPI(noAPI), m)
	}

	r, ok := call(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if !ok || r.Error != nil || r.Result.(map[string]any)["protocolVersion"] != "2025-03-26" {
		t.Fatalf("initialize: %+v", r)
	}
	if _, ok := call(`{"jsonrpc":"2.0","method":"notifications/initialized"}`); ok {
		t.Fatal("notification must not get a response")
	}
	r, _ = call(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	tools := r.Result.(map[string]any)["tools"].([]map[string]any)
	seen := map[string]bool{}
	for _, tl := range tools {
		name := tl["name"].(string)
		if seen[name] {
			t.Fatalf("duplicate tool %s", name)
		}
		seen[name] = true
		if tl["inputSchema"].(map[string]any)["type"] != "object" {
			t.Fatalf("%s: schema not an object", name)
		}
	}
	for _, want := range []string{"task_health", "workers_status", "activity_recent", "task_create", "scope_add", "operator_questions", "approval_decide", "intents_resume_paused", "task_message"} {
		if !seen[want] {
			t.Fatalf("missing tool %s", want)
		}
	}
	r, _ = call(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope"}}`)
	if r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("unknown tool: %+v", r)
	}
	r, _ = call(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"task_get","arguments":{"task_id":"a/b"}}}`)
	if res := r.Result.(map[string]any); res["isError"] != true {
		t.Fatalf("path-injection id must be a tool error: %+v", res)
	}
	r, _ = call(`{"jsonrpc":"2.0","id":5,"method":"bogus"}`)
	if r.Error == nil || r.Error.Code != -32601 {
		t.Fatalf("bogus method: %+v", r)
	}
}

// TestMCPRoundTripPG drives the real mux: auth is enforced on the MCP route,
// and task_create + scope_list round-trip through the internal API calls.
func TestMCPRoundTripPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	post := func(auth, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/mcp-server", bytes.NewReader([]byte(body)))
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	if rec := post("", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated MCP call: %d", rec.Code)
	}

	toolCall := func(name string, args map[string]any) map[string]any {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 7, "method": "tools/call",
			"params": map[string]any{"name": name, "arguments": args}})
		rec := post(tok, string(b))
		if rec.Code != 200 {
			t.Fatalf("%s: HTTP %d %s", name, rec.Code, rec.Body.String())
		}
		var resp struct {
			Result struct {
				Content []struct{ Text string } `json:"content"`
				IsError bool                    `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.Result.IsError {
			t.Fatalf("%s: tool error: %s", name, resp.Result.Content[0].Text)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(resp.Result.Content[0].Text), &out); err != nil {
			t.Fatalf("%s: %v in %s", name, err, resp.Result.Content[0].Text)
		}
		return out
	}

	created := toolCall("task_create", map[string]any{
		"name": "mcp lab", "description": "lab", "target_gate": false,
		"goal":  "Probe the lab target at http://crapi.lab for broken object level authorization; record one record as evidence and stop.",
		"scope": []any{map[string]any{"kind": "root_domain", "value": "crapi.lab"}, map[string]any{"kind": "cidr", "value": "172.21.0.2/32"}},
	})
	id := asMap(created["task"])["id"]
	if id == nil {
		t.Fatalf("no task id: %v", created)
	}
	for _, r := range asSlice(created["scope"]) {
		if asMap(r)["ok"] != true {
			t.Fatalf("scope add failed: %v", r)
		}
	}
	defer toolCall("task_control", map[string]any{"task_id": id, "action": "pause"})

	sc := toolCall("scope_list", map[string]any{"task_id": id})
	got := ""
	for _, r := range asSlice(sc["scope"]) {
		rm := asMap(r)
		if rm["source"] != "manual" {
			t.Fatalf("scope row not operator-approved: %v", rm)
		}
		got += " " + strings.TrimSpace(asString(rm["domain"])+asString(rm["net"])+asString(rm["value"]))
	}
	if !strings.Contains(got, "crapi.lab") || !strings.Contains(got, "172.21.0.2") {
		t.Fatalf("scope rows: %v", sc)
	}
	h1 := toolCall("task_health", map[string]any{"task_id": id})
	if _, ok := h1["signals"]; !ok || h1["intents_by_state"] == nil {
		t.Fatalf("task_health: %v", h1)
	}
	for _, name := range []string{"workers_status", "activity_recent", "coverage_get", "facts_list", "token_usage", "operator_questions", "findings_list"} {
		toolCall(name, map[string]any{"task_id": id})
	}
	if tl := toolCall("tasks_list", nil); len(asSlice(tl["tasks"])) == 0 {
		t.Fatalf("tasks_list empty: %v", tl)
	}
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
