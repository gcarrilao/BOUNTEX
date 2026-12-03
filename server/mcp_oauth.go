package server

// mcp_oauth.go — OAuth 2.1 authorization for the MCP endpoint, per the MCP
// authorization spec: protected-resource metadata (RFC 9728), authorization
// server metadata (RFC 8414), dynamic client registration (RFC 7591), and the
// authorization-code grant with PKCE S256 plus refresh tokens.
//
// An MCP client (Claude Code) gets a 401 with a WWW-Authenticate pointer,
// discovers these endpoints, registers itself, opens /oauth/authorize in the
// operator's browser, and receives a code on its loopback callback. The consent
// page reuses the console session already in the browser (localStorage
// artex_token, same origin), or asks for the console password once.
//
// Everything is stateless except the short-lived authorization codes: client
// ids and refresh tokens are HMAC-signed with the JWT key, and both carry the
// password version, so changing the console password revokes every MCP grant.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	mcpPath           = "/api/mcp-server"
	oauthAccessTTL    = time.Hour
	oauthRefreshTTL   = 30 * 24 * time.Hour
	oauthCodeTTL      = 2 * time.Minute
	oauthMaxRedirects = 5
)

// oauthCodes holds issued authorization codes until redeemed or expired.
type oauthCodes struct {
	mu sync.Mutex
	m  map[string]oauthCode
}

type oauthCode struct {
	clientID, redirectURI, challenge string
	pwd                              int64
	exp                              time.Time
}

func (c *oauthCodes) put(code string, v oauthCode) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]oauthCode{}
	}
	now := time.Now()
	for k, old := range c.m {
		if now.After(old.exp) {
			delete(c.m, k)
		}
	}
	c.m[code] = v
}

// take redeems a code once.
func (c *oauthCodes) take(code string) (oauthCode, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[code]
	delete(c.m, code)
	if !ok || time.Now().After(v.exp) {
		return oauthCode{}, false
	}
	return v, true
}

func (s *Server) registerOAuthRoutes(root *http.ServeMux) {
	root.HandleFunc("GET /.well-known/oauth-protected-resource", s.oauthResourceMeta)
	root.HandleFunc("GET /.well-known/oauth-protected-resource/api/mcp-server", s.oauthResourceMeta)
	root.HandleFunc("GET /.well-known/oauth-authorization-server", s.oauthServerMeta)
	root.HandleFunc("GET /.well-known/oauth-authorization-server/api/mcp-server", s.oauthServerMeta)
	root.HandleFunc("POST /oauth/register", s.oauthRegister)
	root.HandleFunc("GET /oauth/authorize", s.oauthAuthorizePage)
	root.HandleFunc("POST /oauth/token", s.oauthToken)
}

// baseURL is the origin the client reached us at.
func (s *Server) baseURL(r *http.Request) string {
	scheme := "http"
	if s.isHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// mcpChallenge is the WWW-Authenticate value on a 401 from the MCP endpoint.
func (s *Server) mcpChallenge(r *http.Request) string {
	return `Bearer resource_metadata="` + s.baseURL(r) + `/.well-known/oauth-protected-resource/api/mcp-server"`
}

func (s *Server) oauthResourceMeta(w http.ResponseWriter, r *http.Request) {
	b := s.baseURL(r)
	writeJSON(w, 200, map[string]any{
		"resource":                 b + mcpPath,
		"authorization_servers":    []string{b},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "BOUNTEX",
	})
}

func (s *Server) oauthServerMeta(w http.ResponseWriter, r *http.Request) {
	b := s.baseURL(r)
	writeJSON(w, 200, map[string]any{
		"issuer":                                b,
		"authorization_endpoint":                b + "/oauth/authorize",
		"token_endpoint":                        b + "/oauth/token",
		"registration_endpoint":                 b + "/oauth/register",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
		"scopes_supported":                      []string{"bountex"},
	})
}

// --- signed blobs (client ids, refresh tokens) ---

func (s *Server) oauthSign(purpose string, v any) string {
	b, _ := json.Marshal(v)
	p := base64.RawURLEncoding.EncodeToString(b)
	m := hmac.New(sha256.New, s.jwtKey)
	m.Write([]byte(purpose + "|" + p))
	return p + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (s *Server) oauthVerify(purpose, tok string, v any) bool {
	p, sig, ok := strings.Cut(tok, ".")
	if !ok {
		return false
	}
	m := hmac.New(sha256.New, s.jwtKey)
	m.Write([]byte(purpose + "|" + p))
	want := base64.RawURLEncoding.EncodeToString(m.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(p)
	return err == nil && json.Unmarshal(b, v) == nil
}

type oauthClient struct {
	Name      string   `json:"n"`
	Redirects []string `json:"r"`
	Issued    int64    `json:"t"`
}

type oauthRefresh struct {
	ClientID string `json:"c"`
	Pwd      int64  `json:"p"`
	Exp      int64  `json:"e"`
	Nonce    string `json:"x"`
}

// redirectAllowed: loopback http (native clients' callback) or https.
func redirectAllowed(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		return isLoopbackHost(u.Hostname())
	}
	return false
}

func oauthErr(w http.ResponseWriter, code int, kind, desc string) {
	log.Printf("[mcp-oauth] %d %s: %s", code, kind, desc)
	writeJSON(w, code, map[string]any{"error": kind, "error_description": desc})
}

// POST /oauth/register — RFC 7591. The client id is the signed registration.
func (s *Server) oauthRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientName   string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		oauthErr(w, 400, "invalid_client_metadata", "bad JSON")
		return
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > oauthMaxRedirects {
		oauthErr(w, 400, "invalid_redirect_uri", "1-5 redirect_uris required")
		return
	}
	for _, u := range req.RedirectURIs {
		if !redirectAllowed(u) {
			oauthErr(w, 400, "invalid_redirect_uri", "redirect_uri must be https or a loopback http URL: "+u)
			return
		}
	}
	name := clipStr(strings.TrimSpace(req.ClientName), 80)
	if name == "" {
		name = "MCP client"
	}
	now := time.Now().Unix()
	id := s.oauthSign("client", oauthClient{Name: name, Redirects: req.RedirectURIs, Issued: now})
	writeJSON(w, 201, map[string]any{
		"client_id":                  id,
		"client_id_issued_at":        now,
		"client_name":                name,
		"redirect_uris":              req.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
}

// authRequest is a validated /oauth/authorize request.
type authRequest struct {
	Client                                  oauthClient
	ClientID, RedirectURI, State, Challenge string
}

func (s *Server) parseAuthRequest(q url.Values) (authRequest, string) {
	var ar authRequest
	ar.ClientID = q.Get("client_id")
	if !s.oauthVerify("client", ar.ClientID, &ar.Client) {
		return ar, "unknown client_id (register again)"
	}
	ar.RedirectURI = q.Get("redirect_uri")
	ok := false
	for _, u := range ar.Client.Redirects {
		if u == ar.RedirectURI {
			ok = true
		}
	}
	if !ok {
		return ar, "redirect_uri is not registered for this client"
	}
	if q.Get("response_type") != "code" {
		return ar, "response_type must be code"
	}
	if q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) < 43 {
		return ar, "PKCE S256 code_challenge is required"
	}
	ar.Challenge, ar.State = q.Get("code_challenge"), q.Get("state")
	return ar, ""
}

func randToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// GET /oauth/authorize — the consent page.
func (s *Server) oauthAuthorizePage(w http.ResponseWriter, r *http.Request) {
	ar, problem := s.parseAuthRequest(r.URL.Query())
	nonce := randToken(16)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+nonce+"'; script-src 'nonce-"+nonce+"'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
	redirectHost := ""
	if u, err := url.Parse(ar.RedirectURI); err == nil {
		redirectHost = u.Host
	}
	params, _ := json.Marshal(map[string]string{
		"client_id": ar.ClientID, "redirect_uri": ar.RedirectURI, "state": ar.State, "code_challenge": ar.Challenge,
	})
	_ = consentTmpl.Execute(w, map[string]any{
		"Nonce": nonce, "Problem": problem, "Client": ar.Client.Name, "RedirectHost": redirectHost,
		"Params": template.JS(params),
	})
}

// POST /api/oauth/approve — behind requireAuth: the console session in the
// browser approves (or denies) the request; the answer is where to send it.
func (s *Server) oauthApprove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientID      string `json:"client_id"`
		RedirectURI   string `json:"redirect_uri"`
		State         string `json:"state"`
		CodeChallenge string `json:"code_challenge"`
		Deny          bool   `json:"deny"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	ar, problem := s.parseAuthRequest(url.Values{
		"client_id": {req.ClientID}, "redirect_uri": {req.RedirectURI}, "state": {req.State},
		"code_challenge": {req.CodeChallenge}, "code_challenge_method": {"S256"}, "response_type": {"code"},
	})
	if problem != "" {
		writeErr(w, 400, problem)
		return
	}
	u, _ := url.Parse(ar.RedirectURI)
	q := u.Query()
	if req.Deny {
		q.Set("error", "access_denied")
	} else {
		code := randToken(32)
		s.oauth.put(code, oauthCode{clientID: ar.ClientID, redirectURI: ar.RedirectURI, challenge: ar.Challenge,
			pwd: s.pwdVersion.Load(), exp: time.Now().Add(oauthCodeTTL)})
		q.Set("code", code)
	}
	if ar.State != "" {
		q.Set("state", ar.State)
	}
	q.Set("iss", s.baseURL(r))
	u.RawQuery = q.Encode()
	writeJSON(w, 200, map[string]any{"redirect": u.String()})
}

// POST /oauth/token — authorization_code (PKCE) and refresh_token grants.
func (s *Server) oauthToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		oauthErr(w, 400, "invalid_request", "form body expected")
		return
	}
	f := r.PostForm
	var clientID string
	var pwd int64
	switch f.Get("grant_type") {
	case "authorization_code":
		c, ok := s.oauth.take(f.Get("code"))
		if !ok {
			oauthErr(w, 400, "invalid_grant", "code is invalid, used or expired")
			return
		}
		sum := sha256.Sum256([]byte(f.Get("code_verifier")))
		if c.clientID != f.Get("client_id") || c.redirectURI != f.Get("redirect_uri") ||
			subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(c.challenge)) != 1 {
			oauthErr(w, 400, "invalid_grant", "client, redirect_uri or code_verifier mismatch")
			return
		}
		clientID, pwd = c.clientID, c.pwd
	case "refresh_token":
		var rt oauthRefresh
		if !s.oauthVerify("refresh", f.Get("refresh_token"), &rt) || time.Now().Unix() > rt.Exp {
			oauthErr(w, 400, "invalid_grant", "refresh token is invalid or expired")
			return
		}
		if id := f.Get("client_id"); id != "" && id != rt.ClientID {
			oauthErr(w, 400, "invalid_grant", "client mismatch")
			return
		}
		clientID, pwd = rt.ClientID, rt.Pwd
	default:
		oauthErr(w, 400, "unsupported_grant_type", "use authorization_code or refresh_token")
		return
	}
	// A password change since the grant revokes it.
	if s.pwdState.Load() == pwdUnreadable || pwd != s.pwdVersion.Load() {
		oauthErr(w, 400, "invalid_grant", "grant revoked by a password change; authorize again")
		return
	}
	access, err := jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		Pwd: pwd,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: "ARTEX", Audience: jwt.ClaimStrings{"mcp"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(oauthAccessTTL)), IssuedAt: jwt.NewNumericDate(time.Now()),
		},
	}).SignedString(s.jwtKey)
	if err != nil {
		oauthErr(w, 500, "server_error", "token generation failed")
		return
	}
	refresh := s.oauthSign("refresh", oauthRefresh{ClientID: clientID, Pwd: pwd,
		Exp: time.Now().Add(oauthRefreshTTL).Unix(), Nonce: randToken(9)})
	log.Printf("[mcp-oauth] token issued (grant=%s)", f.Get("grant_type"))
	writeJSON(w, 200, map[string]any{
		"access_token": access, "token_type": "Bearer", "expires_in": int(oauthAccessTTL.Seconds()),
		"refresh_token": refresh, "scope": "bountex",
	})
}

var consentTmpl = template.Must(template.New("consent").Parse(`<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Autorizar acceso a BOUNTEX</title>
<style nonce="{{.Nonce}}">
body{font-family:system-ui,sans-serif;background:#0f0b1a;color:#e8e4f3;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}
.card{background:#1a1428;border:1px solid #3a2d5c;border-radius:12px;padding:28px;max-width:420px;width:100%}
h1{font-size:20px;margin:0 0 12px}p{color:#b8b0cc;line-height:1.5}b{color:#fff}
input{width:100%;box-sizing:border-box;padding:10px;border-radius:8px;border:1px solid #3a2d5c;background:#0f0b1a;color:#fff;margin:8px 0}
.row{display:flex;gap:10px;margin-top:16px}button{flex:1;padding:10px;border-radius:8px;border:0;font-weight:600;cursor:pointer}
#ok{background:#6b34db;color:#fff}#no{background:#2a2240;color:#e8e4f3}.err{color:#ff7a7a}.hidden{display:none}
</style></head><body><div class="card">
{{if .Problem}}<h1>Solicitud inválida</h1><p class="err">{{.Problem}}</p>{{else}}
<h1>Autorizar a <b>{{.Client}}</b></h1>
<p><b>{{.Client}}</b> quiere controlar BOUNTEX como operador: tareas, scope, aprobaciones, preguntas de los agentes, hallazgos y tráfico.</p>
<p>Volverás a <b>{{.RedirectHost}}</b>.</p>
<div id="pw" class="hidden"><p>Ingresá la contraseña de la consola:</p><input id="pass" type="password" autocomplete="current-password"></div>
<p id="msg" class="err"></p>
<div class="row"><button id="no">Denegar</button><button id="ok">Autorizar</button></div>
<script nonce="{{.Nonce}}">
const P={{.Params}};
const $=id=>document.getElementById(id);
let tok=localStorage.getItem("artex_token");
async function approve(){
  const r=await fetch("/api/oauth/approve",{method:"POST",headers:{"Content-Type":"application/json","Authorization":"Bearer "+(tok||"")},body:JSON.stringify(P)});
  if(r.status===401){tok=null;$("pw").classList.remove("hidden");$("pass").focus();$("msg").textContent="Sesión no válida: ingresá la contraseña.";return}
  const j=await r.json();
  if(!r.ok){$("msg").textContent=j.error||("error "+r.status);return}
  document.body.innerHTML='<div class="card"><h1>'+"Listo ✔"+'</h1><p>Podés cerrar esta pestaña y volver a Claude Code.</p></div>';
  location.href=j.redirect;
}
function deny(){
  const u=new URL(P.redirect_uri);u.searchParams.set("error","access_denied");if(P.state)u.searchParams.set("state",P.state);
  location.href=u.toString();
}
async function go(){
  $("msg").textContent="";
  if(!tok&&!$("pw").classList.contains("hidden")){
    const r=await fetch("/api/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:"ARTEX",password:$("pass").value})});
    const j=await r.json().catch(()=>({}));
    if(!r.ok){$("msg").textContent=j.error||"login falló";return}
    tok=j.token;localStorage.setItem("artex_token",tok);
  }
  if(!tok){$("pw").classList.remove("hidden");$("pass").focus();return}
  await approve(false);
}
$("ok").onclick=()=>go();$("no").onclick=deny;
$("pass").addEventListener("keydown",e=>{if(e.key==="Enter")go()});
if(!tok)$("pw").classList.remove("hidden");
</script>{{end}}
</div></body></html>`))

// mcpTokenProblem says why a bearer token was refused on the MCP endpoint,
// for the server log (it never echoes the token).
func (s *Server) mcpTokenProblem(tok string) string {
	if tok == "" {
		return "no bearer token"
	}
	claims := &sessionClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(tok, claims)
	if err != nil {
		return "not a JWT (" + err.Error() + ")"
	}
	if !verifyJWT(tok, s.jwtKey, 0) {
		if claims.ExpiresAt != nil && time.Now().After(claims.ExpiresAt.Time) {
			return "expired at " + claims.ExpiresAt.Time.UTC().Format(time.RFC3339)
		}
		return "bad signature (issued with another key?)"
	}
	if s.pwdState.Load() == pwdUnreadable {
		return "password version unreadable"
	}
	return fmt.Sprintf("password version mismatch (token %d, current %d)", claims.Pwd, s.pwdVersion.Load())
}
