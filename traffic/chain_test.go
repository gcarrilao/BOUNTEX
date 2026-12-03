package traffic

import (
	"net"
	"net/http"
	"net/url"
	"testing"

	"github.com/Autumn-27/artex/chain"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

type addrConn struct {
	net.Conn
	local, remote net.Addr
	closed        bool
}

func (c *addrConn) LocalAddr() net.Addr  { return c.local }
func (c *addrConn) RemoteAddr() net.Addr { return c.remote }
func (c *addrConn) Close() error         { c.closed = true; return nil }

func tcpAddr(s string) net.Addr { a, _ := net.ResolveTCPAddr("tcp", s); return a }

func chainFlow(conn *addrConn, method, auth string) *mproxy.Flow {
	u, _ := url.Parse("https://crapi.lab/identity/api/v2/user/dashboard")
	h := http.Header{}
	if auth != "" {
		h.Set("Proxy-Authorization", auth)
	}
	return &mproxy.Flow{
		ConnContext: &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{Conn: conn}},
		Request:     &mproxy.Request{Method: method, URL: u, Header: h},
	}
}

func TestSandboxChainAttribution(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	const secret = "runner-secret"
	// "localhost" resolves to 127.0.0.1: connections arriving there count as
	// the egress side, like the bountex-mitm alias in compose.
	tr.SetSandboxChain(secret, "localhost", func(task string) string { return "artex-egress-" + task + ":3128" })
	s := &sink{t: tr}

	// An egress proxy authenticated as task 7: its CONNECT is attributed, its
	// upstream is task 7's egress proxy with the return token, and the
	// credentials never travel on.
	good := &addrConn{local: tcpAddr("127.0.0.1:8788"), remote: tcpAddr("172.30.0.5:40000")}
	f := chainFlow(good, http.MethodConnect, chain.BasicAuth("task-7", chain.TaskToken(secret, "7")))
	s.Requestheaders(f)
	if f.Response != nil || good.closed {
		t.Fatal("authenticated egress proxy refused")
	}
	if f.Request.Header.Get("Proxy-Authorization") != "" {
		t.Fatal("chain credentials forwarded")
	}
	if got := tr.flowTask(f); got != "7" {
		t.Fatalf("flowTask = %q", got)
	}
	// Requests inside the tunnel carry no credentials; the connection does.
	inner := chainFlow(good, http.MethodGet, "")
	s.Requestheaders(inner)
	if inner.Response != nil || tr.flowTask(inner) != "7" {
		t.Fatal("tunnelled request lost its task")
	}
	up, err := tr.upstreamFor(&http.Request{RemoteAddr: "172.30.0.5:40000"})
	if err != nil || up == nil || up.Host != "artex-egress-7:3128" {
		t.Fatalf("upstream = %v, %v", up, err)
	}
	if pw, _ := up.User.Password(); up.User.Username() != chain.ReturnUser || pw != chain.ReturnToken(secret, "7") {
		t.Fatalf("return hop credentials: %v", up.User)
	}

	// Task 8's token cannot speak for task 7.
	spoof := &addrConn{local: tcpAddr("127.0.0.1:8788"), remote: tcpAddr("172.30.0.6:40000")}
	f = chainFlow(spoof, http.MethodGet, chain.BasicAuth("task-7", chain.TaskToken(secret, "8")))
	s.Requestheaders(f)
	if f.Response == nil || f.Response.StatusCode != http.StatusProxyAuthRequired {
		t.Fatal("forged task credentials accepted")
	}
	if _, err := tr.upstreamFor(&http.Request{RemoteAddr: "172.30.0.6:40000"}); err == nil {
		t.Fatal("refused connection got an upstream")
	}

	// No credentials on the egress side: a CONNECT is cut off.
	anon := &addrConn{local: tcpAddr("127.0.0.1:8788"), remote: tcpAddr("172.30.0.9:40000")}
	f = chainFlow(anon, http.MethodConnect, "")
	s.Requestheaders(f)
	if !anon.closed {
		t.Fatal("unauthenticated egress-side CONNECT not closed")
	}

	// A local client (artex's own tools) on another address is untouched and
	// keeps the global upstream.
	local := &addrConn{local: tcpAddr("10.9.9.9:8788"), remote: tcpAddr("10.9.9.9:50000")}
	f = chainFlow(local, http.MethodGet, "")
	s.Requestheaders(f)
	if f.Response != nil || local.closed || tr.flowTask(f) != "" {
		t.Fatal("local client affected by the chain")
	}
	if up, err := tr.upstreamFor(&http.Request{RemoteAddr: "10.9.9.9:50000"}); err != nil || up != nil {
		t.Fatalf("local upstream = %v, %v", up, err)
	}

	// Disconnect forgets the attribution.
	s.ClientDisconnected(&mproxy.ClientConn{Conn: good})
	if up, _ := tr.upstreamFor(&http.Request{RemoteAddr: "172.30.0.5:40000"}); up != nil {
		t.Fatal("attribution survived disconnect")
	}
}

func TestExchangeTaskFilter(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	u, _ := url.Parse("http://crapi.lab/workshop/api/shop/orders/3")
	for _, task := range []string{"7", "", "9"} {
		tr.recordViews(requestView{method: "GET", url: u, header: http.Header{}, task: task},
			responseView{status: 200, header: http.Header{}}, nil)
	}
	rows, n, err := tr.Page(PageQuery{TaskID: "7", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || n != 1 || len(rows) != 1 {
		t.Fatalf("task filter: %d rows, total %d, %v", len(rows), n, err)
	}
	if _, n, _ := tr.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 10); n != 3 {
		t.Fatalf("unfiltered total %d", n)
	}
}
