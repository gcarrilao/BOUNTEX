package traffic

// chain.go — the recording proxy's side of the sandbox proxy chain:
//
//	worker → task egress proxy (scope) → this MITM (records) → task egress proxy → target
//
// A task's egress proxy authenticates every request it sends here as
// "task-<id>" with chain.TaskToken. The client connection is then attributed to
// that task: each exchange recorded on it carries the task id, and its upstream
// is that task's egress proxy (the return hop, authenticated with
// chain.ReturnToken), so the egress proxy keeps the last word on scope and the
// MITM never dials a sandboxed task's target itself.
//
// Clients reaching this proxy through the egress network without valid task
// credentials are refused: nothing on that network but the task egress proxies
// should speak to it. Local clients (artex's own tools) are untouched.

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/chain"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

var errChainRefused = errors.New("recording proxy: client on the egress network without valid task credentials")

type chainState struct {
	secret string
	// egressAddr names a task's egress proxy (host:port) for the return hop.
	egressAddr func(taskID string) string
	// alias is this proxy's name on the egress network; its addresses tell the
	// egress-side listener addresses apart from local ones.
	alias string

	conns    sync.Map // client RemoteAddr string -> task id
	rejected sync.Map // client RemoteAddr string -> struct{}

	mu       sync.Mutex
	sideIPs  map[string]bool
	resolved time.Time
}

// SetSandboxChain enables task attribution for sandboxed workers. secret is the
// runner token both sides derive the chain tokens from; alias is this proxy's
// DNS name on the egress network; egressAddr names a task's egress proxy.
// An empty secret disables the chain.
func (t *Traffic) SetSandboxChain(secret, alias string, egressAddr func(taskID string) string) {
	if secret == "" || egressAddr == nil {
		t.chain.Store(nil)
		return
	}
	t.chain.Store(&chainState{secret: secret, alias: alias, egressAddr: egressAddr})
}

// egressSide reports whether a client connection arrived on one of this
// proxy's egress-network addresses.
func (c *chainState) egressSide(local net.Addr) bool {
	if c.alias == "" || local == nil {
		return false
	}
	host, _, err := net.SplitHostPort(local.String())
	if err != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sideIPs == nil || time.Since(c.resolved) > time.Minute {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ips, err := net.DefaultResolver.LookupHost(ctx, c.alias)
		cancel()
		if err == nil {
			c.sideIPs = map[string]bool{}
			for _, ip := range ips {
				c.sideIPs[ip] = true
			}
			c.resolved = time.Now()
		} else if c.sideIPs == nil {
			slog.Warn("[traffic] chain: cannot resolve own egress alias", "alias", c.alias, "err", err)
			return false
		}
	}
	return c.sideIPs[host]
}

// authenticate attributes a client connection from its first request's
// Proxy-Authorization. It returns false when the request must be refused.
func (c *chainState) authenticate(f *mproxy.Flow) bool {
	conn := f.ConnContext.ClientConn.Conn
	if conn == nil {
		return true
	}
	key := conn.RemoteAddr().String()
	if _, ok := c.conns.Load(key); ok {
		return true
	}
	if _, bad := c.rejected.Load(key); bad {
		return false
	}
	user, pass, ok := chain.ParseBasic(f.Request.Header.Get("Proxy-Authorization"))
	if ok && strings.HasPrefix(user, chain.TaskUserPrefix) {
		task := strings.TrimPrefix(user, chain.TaskUserPrefix)
		if task != "" && chain.Equal(pass, chain.TaskToken(c.secret, task)) {
			c.conns.Store(key, task)
			return true
		}
		c.rejected.Store(key, struct{}{})
		slog.Warn("[traffic] chain: bad task credentials", "client", key, "task", task)
		return false
	}
	if c.egressSide(conn.LocalAddr()) {
		c.rejected.Store(key, struct{}{})
		slog.Warn("[traffic] chain: unauthenticated client on the egress network", "client", key)
		return false
	}
	return true
}

// chainGate runs first in Requestheaders. A refused CONNECT cannot be answered
// from an addon, so its connection is closed and the upstream lookup fails;
// a refused plain request is answered 407 here.
func (s *sink) chainGate(f *mproxy.Flow) {
	if s.t == nil {
		return
	}
	c := s.t.chain.Load()
	if c == nil || c.authenticate(f) {
		return
	}
	if f.Request.Method == http.MethodConnect {
		_ = f.ConnContext.ClientConn.Conn.Close()
		return
	}
	f.Response = &mproxy.Response{
		StatusCode: http.StatusProxyAuthRequired,
		Header:     http.Header{"Content-Type": {"text/plain"}},
		Body:       []byte(errChainRefused.Error() + "\n"),
	}
}

// chainForget drops a closed connection's attribution.
func (t *Traffic) chainForget(c *mproxy.ClientConn) {
	ch := t.chain.Load()
	if ch == nil || c == nil || c.Conn == nil {
		return
	}
	key := c.Conn.RemoteAddr().String()
	ch.conns.Delete(key)
	ch.rejected.Delete(key)
}

// flowTask is the task a flow's client connection was attributed to, or "".
func (t *Traffic) flowTask(f *mproxy.Flow) string {
	ch := t.chain.Load()
	if ch == nil || f == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil || f.ConnContext.ClientConn.Conn == nil {
		return ""
	}
	if v, ok := ch.conns.Load(f.ConnContext.ClientConn.Conn.RemoteAddr().String()); ok {
		return v.(string)
	}
	return ""
}

// upstreamFor picks a request's upstream: the attributed task's egress proxy
// (return hop), or the global egress proxy (nil = direct).
func (t *Traffic) upstreamFor(r *http.Request) (*url.URL, error) {
	if ch := t.chain.Load(); ch != nil && r != nil {
		if _, bad := ch.rejected.Load(r.RemoteAddr); bad {
			return nil, errChainRefused
		}
		if v, ok := ch.conns.Load(r.RemoteAddr); ok {
			task := v.(string)
			return &url.URL{
				Scheme: "http",
				User:   url.UserPassword(chain.ReturnUser, chain.ReturnToken(ch.secret, task)),
				Host:   ch.egressAddr(task),
			}, nil
		}
	}
	return t.upstream.Load(), nil
}
