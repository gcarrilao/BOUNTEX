package sandbox

// proxy_chain.go — the egress proxy's side of the recording chain:
//
//	worker → egress proxy (this; scope check) → recording MITM (artex)
//	       → egress proxy (this; scope check + pinned dial) → target
//
// With a MITM configured, a worker's HTTP(S) proxy request is checked against
// the task scope and then sent to the recording proxy, authenticated as this
// task. The recording proxy records it and sends it back here on its return
// hop, authenticated with the return token; that hop takes the ordinary path
// (scope check again, DNS-pinned direct dial). The egress proxy therefore stays
// the last hop to every target, and the MITM never dials a target itself.
// SOCKS5 (raw TCP tools) is not chained: it carries no HTTP to record.
//
// The chain fails closed: if the recording proxy is unreachable or refuses the
// request, the worker gets a 502 rather than an unrecorded direct connection.

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/chain"
)

// ChainConfig enables the recording chain on an EgressProxy.
type ChainConfig struct {
	MITMAddr    string // host:port of the recording proxy
	TaskID      string
	TaskToken   string // chain.TaskToken: this proxy toward the MITM
	ReturnToken string // chain.ReturnToken: the MITM toward this proxy
}

func (c *ChainConfig) enabled() bool {
	return c != nil && c.MITMAddr != "" && c.TaskToken != "" && c.ReturnToken != ""
}

// isReturnHop reports whether r is the recording proxy's return hop.
func (c *ChainConfig) isReturnHop(r *http.Request) bool {
	user, pass, ok := chain.ParseBasic(r.Header.Get("Proxy-Authorization"))
	return ok && user == chain.ReturnUser && chain.Equal(pass, c.ReturnToken)
}

func (c *ChainConfig) authHeader() string {
	return chain.BasicAuth(chain.TaskUserPrefix+c.TaskID, c.TaskToken)
}

const chainDialTimeout = 10 * time.Second

// handleConnectViaMITM checks the CONNECT target and tunnels it through the MITM.
func (p *EgressProxy) handleConnectViaMITM(w http.ResponseWriter, r *http.Request) {
	host, port, err := splitHostPortDefault(r.Host, 443)
	if err != nil {
		http.Error(w, "bad CONNECT host", http.StatusBadRequest)
		return
	}
	if err := p.checkTarget(r.Context(), host, port, "https-connect"); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	up, err := net.DialTimeout("tcp", p.Chain.MITMAddr, chainDialTimeout)
	if err != nil {
		p.Policy.logDecision(host, port, "", "https-connect", "error", 0)
		http.Error(w, "recording proxy unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Close()
	_ = up.SetDeadline(time.Now().Add(chainDialTimeout))
	if _, err := fmt.Fprintf(up, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", target, target, p.Chain.authHeader()); err != nil {
		http.Error(w, "recording proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	br := bufio.NewReader(up)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		http.Error(w, "recording proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		http.Error(w, "recording proxy refused the tunnel: "+resp.Status, http.StatusBadGateway)
		return
	}
	_ = up.SetDeadline(time.Time{})

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	n := relayBidirectional(clientConn, buf, &bufferedConn{Conn: up, r: br})
	p.Policy.logDecision(host, port, "", "https-connect-recorded", "allow", n)
}

// handlePlainViaMITM checks a plain-HTTP proxy request and forwards it through the MITM.
func (p *EgressProxy) handlePlainViaMITM(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "absolute URL required for proxy", http.StatusBadRequest)
		return
	}
	defaultPort := 80
	if r.URL.Scheme == "https" {
		defaultPort = 443
	}
	host, port, err := splitHostPortDefault(r.URL.Host, defaultPort)
	if err != nil {
		http.Error(w, "bad target host", http.StatusBadRequest)
		return
	}
	if err := p.checkTarget(r.Context(), host, port, "http"); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authorization")
	mitm := &url.URL{Scheme: "http", Host: p.Chain.MITMAddr}
	tr := &http.Transport{
		Proxy:              http.ProxyURL(mitm),
		ProxyConnectHeader: http.Header{"Proxy-Authorization": {p.Chain.authHeader()}},
		DialContext:        (&net.Dialer{Timeout: chainDialTimeout}).DialContext,
		DisableKeepAlives:  true,
		DisableCompression: true,
	}
	// Plain-HTTP proxying sends Proxy-Authorization on the request itself.
	outReq.Header.Set("Proxy-Authorization", p.Chain.authHeader())
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		p.Policy.logDecision(host, port, "", "http", "error", 0)
		http.Error(w, "recording proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(w, resp.Body)
	p.Policy.logDecision(host, port, "", "http-recorded", "allow", n)
}

// checkTarget applies the scope policy without dialing (the return hop dials).
func (p *EgressProxy) checkTarget(ctx context.Context, host string, port int, protocol string) error {
	if port <= 0 || port > 65535 {
		p.Policy.logDecision(host, port, "", protocol, "deny", 0)
		return fmt.Errorf("egress denied: invalid port %d", port)
	}
	addr, err := p.Policy.ResolveAndCheck(ctx, host)
	if err != nil {
		ip := ""
		if addr.IsValid() {
			ip = addr.String()
		}
		p.Policy.logDecision(host, port, ip, protocol, "deny", 0)
		return err
	}
	return nil
}

// bufferedConn reads through r first (bytes the CONNECT reply read ahead).
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }
