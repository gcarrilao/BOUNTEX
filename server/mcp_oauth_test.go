package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestRedirectAllowed(t *testing.T) {
	for u, want := range map[string]bool{
		"http://localhost:33418/callback": true,
		"http://127.0.0.1:9/cb":           true,
		"https://app.example/cb":          true,
		"http://evil.example/cb":          false,
		"javascript:alert(1)":             false,
		"http://localhost/cb#frag":        false,
	} {
		if got := redirectAllowed(u); got != want {
			t.Errorf("%s: got %v", u, got)
		}
	}
}

// TestMCPOAuthFlow walks the whole MCP authorization dance against the real
// handler: 401 challenge → metadata → registration → consent approve (with the
// console session) → token (PKCE) → MCP call → refresh. No database needed:
// the server needs its manager (PostgreSQL) to start.
func TestMCPOAuthFlowPG(t *testing.T) {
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
	console, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, ctype, body, bearer string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://bountex.test"+path, strings.NewReader(body))
		if ctype != "" {
			r.Header.Set("Content-Type", ctype)
		}
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	js := func(rec *httptest.ResponseRecorder) map[string]any {
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return m
	}
	initMsg := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`

	rec := do("POST", "/api/mcp-server", "application/json", initMsg, "")
	if rec.Code != 401 || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "http://bountex.test/.well-known/oauth-protected-resource/api/mcp-server") {
		t.Fatalf("challenge: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	if m := js(do("GET", "/.well-known/oauth-protected-resource/api/mcp-server", "", "", "")); m["resource"] != "http://bountex.test/api/mcp-server" {
		t.Fatalf("resource meta: %v", m)
	}
	meta := js(do("GET", "/.well-known/oauth-authorization-server", "", "", ""))
	if meta["token_endpoint"] != "http://bountex.test/oauth/token" {
		t.Fatalf("server meta: %v", meta)
	}

	if rec := do("POST", "/oauth/register", "application/json", `{"redirect_uris":["http://evil.example/cb"]}`, ""); rec.Code != 400 {
		t.Fatalf("non-loopback http redirect accepted: %d", rec.Code)
	}
	reg := js(do("POST", "/oauth/register", "application/json", `{"client_name":"Claude Code","redirect_uris":["http://localhost:5555/callback"]}`, ""))
	clientID, _ := reg["client_id"].(string)
	if clientID == "" {
		t.Fatalf("register: %v", reg)
	}

	verifier := "verifier-0123456789-0123456789-0123456789-abcdef"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	q := url.Values{"client_id": {clientID}, "redirect_uri": {"http://localhost:5555/callback"}, "response_type": {"code"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "state": {"st8"}}
	page := do("GET", "/oauth/authorize?"+q.Encode(), "", "", "")
	if page.Code != 200 || !strings.Contains(page.Body.String(), "Claude Code") || strings.Contains(page.Body.String(), "Solicitud inválida") {
		t.Fatalf("consent page: %d", page.Code)
	}
	bad := url.Values{}
	for k, v := range q {
		bad[k] = v
	}
	bad.Set("redirect_uri", "http://localhost:6666/other")
	if !strings.Contains(do("GET", "/oauth/authorize?"+bad.Encode(), "", "", "").Body.String(), "Solicitud inválida") {
		t.Fatal("unregistered redirect_uri must be refused")
	}

	approveBody, _ := json.Marshal(map[string]string{"client_id": clientID, "redirect_uri": "http://localhost:5555/callback", "state": "st8", "code_challenge": challenge})
	if rec := do("POST", "/api/oauth/approve", "application/json", string(approveBody), ""); rec.Code != 401 {
		t.Fatalf("approve without console session: %d", rec.Code)
	}
	ap := js(do("POST", "/api/oauth/approve", "application/json", string(approveBody), console))
	ru, err := url.Parse(ap["redirect"].(string))
	if err != nil || ru.Host != "localhost:5555" || ru.Query().Get("state") != "st8" || ru.Query().Get("code") == "" {
		t.Fatalf("approve redirect: %v", ap)
	}
	code := ru.Query().Get("code")

	tokenForm := func(f url.Values) map[string]any {
		return js(do("POST", "/oauth/token", "application/x-www-form-urlencoded", f.Encode(), ""))
	}
	wrong := tokenForm(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
		"redirect_uri": {"http://localhost:5555/callback"}, "code_verifier": {"wrong-verifier-wrong-verifier-wrong-verifier"}})
	if wrong["error"] != "invalid_grant" {
		t.Fatalf("bad verifier accepted: %v", wrong)
	}
	// The failed attempt burned the code (single use).
	if again := tokenForm(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
		"redirect_uri": {"http://localhost:5555/callback"}, "code_verifier": {verifier}}); again["error"] != "invalid_grant" {
		t.Fatalf("code reused: %v", again)
	}

	ap = js(do("POST", "/api/oauth/approve", "application/json", string(approveBody), console))
	ru, _ = url.Parse(ap["redirect"].(string))
	tok := tokenForm(url.Values{"grant_type": {"authorization_code"}, "code": {ru.Query().Get("code")}, "client_id": {clientID},
		"redirect_uri": {"http://localhost:5555/callback"}, "code_verifier": {verifier}})
	access, _ := tok["access_token"].(string)
	refresh, _ := tok["refresh_token"].(string)
	if access == "" || refresh == "" {
		t.Fatalf("token: %v", tok)
	}
	if rec := do("POST", "/api/mcp-server", "application/json", initMsg, access); rec.Code != 200 {
		t.Fatalf("MCP with access token: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("POST", "/api/mcp-server", "application/json", initMsg, refresh); rec.Code != 401 {
		t.Fatalf("refresh token must not work as an access token: %d", rec.Code)
	}
	re := tokenForm(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}})
	if a, _ := re["access_token"].(string); a == "" {
		t.Fatalf("refresh: %v", re)
	}
	// A password change revokes the grant.
	s.applyPasswordVersion(s.pwdVersion.Load() + 1)
	if re := tokenForm(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}); re["error"] != "invalid_grant" {
		t.Fatalf("refresh after password change: %v", re)
	}
}
