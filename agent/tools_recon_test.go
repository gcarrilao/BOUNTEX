package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func callRecon(t *testing.T, in map[string]any) (string, bool) {
	t.Helper()
	raw, _ := json.Marshal(in)
	res, err := (&ToolSet{}).reconContext().Call(context.Background(), raw, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten(), res.IsError
}

func TestReconContextNotConfigured(t *testing.T) {
	SetReconConfig("", "")
	if out, isErr := callRecon(t, map[string]any{"host": "a.example.com"}); !isErr || !strings.Contains(out, "not connected") {
		t.Fatalf("got %q", out)
	}
}

// The tool posts {"host"} with the scoped bearer token, straight (no proxy), and
// returns the script's JSON, capped.
func TestReconContextCallsTheScript(t *testing.T) {
	var gotAuth, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		b := make([]byte, 200)
		n, _ := r.Body.Read(b)
		gotBody = string(b[:n])
		_, _ = w.Write([]byte(`{"host":"a.example.com","known":true,"strong_signals":["API spec exposed"]}`))
	}))
	defer srv.Close()
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1") // must be ignored
	SetReconConfig(srv.URL+"/run", "tok-123")
	defer SetReconConfig("", "")

	out, isErr := callRecon(t, map[string]any{"host": " a.example.com "})
	if isErr || !strings.Contains(out, "API spec exposed") {
		t.Fatalf("got %q", out)
	}
	if gotAuth != "Bearer tok-123" || gotBody != `{"host":"a.example.com"}` {
		t.Fatalf("auth %q body %q", gotAuth, gotBody)
	}
	if _, isErr := callRecon(t, map[string]any{}); !isErr {
		t.Fatal("empty host must be refused")
	}
}

func TestReconContextReportsPipelineErrorsAndCaps(t *testing.T) {
	prev := reconFetch
	defer func() { reconFetch = prev }()
	SetReconConfig("http://x", "t")
	defer SetReconConfig("", "")
	reconFetch = func(context.Context, string, string, string) ([]byte, error) {
		return []byte(strings.Repeat("a", reconMaxBytes+500)), nil
	}
	out, isErr := callRecon(t, map[string]any{"host": "a.example.com"})
	if isErr || len(out) > reconMaxBytes+50 || !strings.HasSuffix(out, "[truncated]") {
		t.Fatalf("len %d err %v", len(out), isErr)
	}
}
