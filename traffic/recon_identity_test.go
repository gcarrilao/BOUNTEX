package traffic

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/chain"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func taskSink(t *testing.T) (*sink, *addrConn) {
	t.Helper()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	const secret = "runner-secret"
	tr.SetSandboxChain(secret, "", func(task string) string { return "artex-egress-" + task + ":3128" })
	s := &sink{t: tr}
	conn := &addrConn{local: tcpAddr("127.0.0.1:8788"), remote: tcpAddr("172.30.0.5:40000")}
	s.Requestheaders(chainFlow(conn, http.MethodConnect, chain.BasicAuth("task-7", chain.TaskToken(secret, "7"))))
	return s, conn
}

func control(f *mproxy.Flow) string {
	if f.Response == nil {
		return ""
	}
	return f.Response.Header.Get("X-Bountex-Control")
}

// X-Bountex-Identity becomes the identity's session; it never reaches the
// target, and a request that cannot get the session is not sent anonymous.
func TestIdentityMarker(t *testing.T) {
	s, conn := taskSink(t)
	s.t.SetIdentityResolver(func(task, host, name string) ([]ReplayHeader, error) {
		if task == "7" && name == "attacker" {
			return []ReplayHeader{{Name: "Cookie", Value: "sess=att"}, {Name: "Authorization", Value: "Bearer tok"}}, nil
		}
		return nil, errors.New("no identity")
	})
	f := chainFlow(conn, http.MethodGet, "")
	f.Request.Header.Set(IdentityMarker, "attacker")
	f.Request.Header.Set("Cookie", "stale=1")
	s.Requestheaders(f)
	if f.Response != nil || f.Request.Header.Get("Cookie") != "sess=att" || f.Request.Header.Get("Authorization") != "Bearer tok" {
		t.Fatalf("session not injected: resp=%v headers=%v", f.Response, f.Request.Header)
	}
	if f.Request.Header.Get(IdentityMarker) != "" {
		t.Fatal("marker leaked to the target")
	}

	g := chainFlow(conn, http.MethodGet, "")
	g.Request.Header.Set(IdentityMarker, "ghost")
	s.Requestheaders(g)
	if control(g) != "identity" {
		t.Fatalf("unknown identity was sent: %v", g.Response)
	}

	local := &addrConn{local: tcpAddr("10.9.9.9:8788"), remote: tcpAddr("10.9.9.9:50000")}
	h := chainFlow(local, http.MethodGet, "")
	h.Request.Header.Set(IdentityMarker, "attacker")
	s.Requestheaders(h)
	if control(h) != "identity" || h.Request.Header.Get("Cookie") != "" {
		t.Fatal("unattributed traffic got a session")
	}
}

func reconFlow(conn *addrConn, method, rawURL, ctype, body string) *mproxy.Flow {
	f := chainFlow(conn, method, "")
	f.Request.URL, _ = url.Parse(rawURL)
	f.Request.Header.Set(ModeMarker, "recon")
	if body != "" {
		f.Request.Header.Set("Content-Type", ctype)
		f.Request.Header.Set("Content-Length", strconv.Itoa(len(body)))
		f.Request.Body = []byte(body)
	}
	return f
}

// Recon mode lets reads and GraphQL queries through, and nothing that writes.
func TestReconGate(t *testing.T) {
	s, conn := taskSink(t)
	const gql = "https://app.lab/graphql"
	cases := []struct {
		name, method, url, ctype, body string
		sent                           bool
	}{
		{"get", http.MethodGet, "https://app.lab/api/me", "", "", true},
		{"head", http.MethodHead, "https://app.lab/", "", "", true},
		{"get mutation", http.MethodGet, gql + "?query=mutation%7Bx%7D", "", "", false},
		{"query", http.MethodPost, gql, "application/json", `{"query":"query Me { me { id } }"}`, true},
		{"introspection", http.MethodPost, gql, "application/json", `{"query":"{ __schema { types { name } } }"}`, true},
		{"batch of queries", http.MethodPost, gql, "application/json", `[{"query":"{a}"},{"query":"query B {b}"}]`, true},
		{"mutation", http.MethodPost, gql, "application/json", `{"query":"mutation { deleteFile(id:1) { ok } }"}`, false},
		{"mutation in batch", http.MethodPost, gql, "application/json", `[{"query":"{a}"},{"query":"mutation M {x}"}]`, false},
		{"mutation word in string", http.MethodPost, gql, "application/json", `{"query":"{ search(q:\"mutation\") { id } }"}`, true},
		{"field named mutation", http.MethodPost, gql, "application/json", `{"query":"{ audit { mutation } }"}`, true},
		{"subscription", http.MethodPost, gql, "application/graphql", `subscription { events }`, false},
		{"persisted hash", http.MethodPost, gql, "application/json", `{"extensions":{"persistedQuery":{"sha256Hash":"ab"}}}`, false},
		{"plain form post", http.MethodPost, "https://app.lab/settings", "application/x-www-form-urlencoded", "name=x", false},
		{"put", http.MethodPut, "https://app.lab/api/me", "", "", false},
		{"delete", http.MethodDelete, "https://app.lab/api/files/1", "", "", false},
	}
	for _, c := range cases {
		f := reconFlow(conn, c.method, c.url, c.ctype, c.body)
		s.Requestheaders(f)
		if f.Response == nil {
			s.Request(f)
		}
		if sent := f.Response == nil; sent != c.sent {
			t.Errorf("%s: sent=%v want %v (%v)", c.name, sent, c.sent, f.Response)
		}
		if f.Response == nil && f.Request.Header.Get(ModeMarker) != "" {
			t.Errorf("%s: mode marker leaked to the target", c.name)
		}
	}

	// A POST whose size is unknown never reaches the body check: refused.
	f := reconFlow(conn, http.MethodPost, gql, "", "")
	s.Requestheaders(f)
	if control(f) != "recon-gate" {
		t.Fatal("chunked recon POST was not refused")
	}

	// With an identity, a logout URL would end the recorded session.
	g := reconFlow(conn, http.MethodGet, "https://app.lab/account/logout", "", "")
	g.Request.Header.Set(IdentityMarker, "attacker")
	s.Requestheaders(g)
	if control(g) != "recon-gate" {
		t.Fatal("authenticated recon reached logout")
	}
}
