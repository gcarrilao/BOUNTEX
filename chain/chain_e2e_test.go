package chain_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/chain"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// TestChainEndToEnd runs the whole path in one process:
// client → egress proxy (scope) → recording MITM (attributes task 7) →
// egress proxy (return hop) → target, for plain HTTP and HTTPS, and checks
// that both exchanges are recorded under task 7 while an out-of-scope target
// is refused before it reaches the MITM.
func TestChainEndToEnd(t *testing.T) {
	const secret, task = "runner-secret", "7"
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "plain:"+r.URL.Path)
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tls:"+r.URL.Path)
	}))
	defer secure.Close()

	// Egress proxy of task 7: scope 127.0.0.1/32 only.
	logger := sandbox.NewEgressLogger(task, filepath.Join(t.TempDir(), "egress.jsonl"), io.Discard)
	defer logger.Close()
	pol, err := sandbox.NewEgressPolicy(task, []string{"target.test"}, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	// Forged MITM certificates carry DNS names only, so HTTPS goes by name.
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	egressLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer egressLn.Close()

	// Recording MITM.
	mitmAddr := freeAddr(t)
	tr, err := traffic.Open(t.TempDir(), mitmAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.SetSandboxChain(secret, "", func(string) string { return egressLn.Addr().String() })
	go func() { _ = tr.Start() }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.Dial("tcp", mitmAddr)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("MITM did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}

	ep := sandbox.NewEgressProxy(pol)
	ep.Chain = &sandbox.ChainConfig{MITMAddr: mitmAddr, TaskID: task,
		TaskToken: chain.TaskToken(secret, task), ReturnToken: chain.ReturnToken(secret, task)}
	srv := &http.Server{Handler: ep}
	go func() { _ = srv.Serve(egressLn) }()
	defer srv.Close()

	caPEM, err := os.ReadFile(tr.CACertPath())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	proxyURL, _ := url.Parse("http://" + egressLn.Addr().String())
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}}
	get := func(u string) string {
		t.Helper()
		resp, err := cl.Get(u)
		if err != nil {
			t.Fatalf("GET %s: %v", u, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("GET %s: %d %s", u, resp.StatusCode, b)
		}
		return string(b)
	}
	if got := get(plain.URL + "/plain-path"); got != "plain:/plain-path" {
		t.Fatalf("plain body %q", got)
	}
	// The worker trusts only the MITM CA: a 200 proves the tunnel was intercepted.
	_, securePort, _ := net.SplitHostPort(strings.TrimPrefix(secure.URL, "https://"))
	if got := get("https://app.target.test:" + securePort + "/tls-path"); got != "tls:/tls-path" {
		t.Fatalf("tls body %q", got)
	}
	// Out of scope: refused by the egress proxy, never recorded.
	if resp, err := cl.Get("http://10.255.255.1:81/nope"); err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("out-of-scope status %d", resp.StatusCode)
		}
	}

	var rows []traffic.ExchangeMeta
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		rows, _, _ = tr.Page(traffic.PageQuery{TaskID: task, RespMin: -1, RespMax: -1}, 0, 10)
		if len(rows) >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	paths := ""
	for _, r := range rows {
		paths += " " + r.URL
	}
	if len(rows) != 2 || !strings.Contains(paths, "/plain-path") || !strings.Contains(paths, "/tls-path") {
		t.Fatalf("recorded under task %s: %d rows:%s", task, len(rows), paths)
	}
	if _, n, _ := tr.Page(traffic.PageQuery{TaskID: "8", RespMin: -1, RespMax: -1}, 0, 10); n != 0 {
		t.Fatalf("task 8 sees %d exchanges", n)
	}
}
