package traffic

import (
	"net/http"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Request headers a task's commands add to have the recording proxy act for
// them. The proxy always removes them before the request leaves.
const (
	// IdentityMarker names one of the task's identities: the proxy sends the
	// request with that identity's session (cookies, bearer, headers), so a
	// command never handles the secrets itself.
	IdentityMarker = "X-Bountex-Identity"
	// ModeMarker "recon" makes the request read-only (recon_gate.go).
	ModeMarker = "X-Bountex-Mode"
)

// IdentityResolver returns the session headers of the task's identity name for
// a request to host, or an error saying why it cannot be used there.
type IdentityResolver func(task, host, name string) ([]ReplayHeader, error)

// SetIdentityResolver installs (or clears, with nil) the identity hook.
func (t *Traffic) SetIdentityResolver(fn IdentityResolver) {
	if fn == nil {
		t.identityResolve.Store(nil)
		return
	}
	t.identityResolve.Store(&fn)
}

// controlResponse is the proxy's own answer to a request it did not send.
func controlResponse(kind, msg string) *mproxy.Response {
	return &mproxy.Response{
		StatusCode: http.StatusForbidden,
		Header:     http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "X-Bountex-Control": {kind}},
		Body:       []byte("[BOUNTEX platform control, not target defense] " + msg + "\n"),
	}
}

// injectIdentity replaces X-Bountex-Identity with the named identity's session.
// A request that names an identity is never sent without it: an unknown
// identity, or one for another site, gets a control response instead of going
// out anonymous (which would read as "access denied" to the agent).
func (s *sink) injectIdentity(f *mproxy.Flow) {
	name := strings.TrimSpace(f.Request.Header.Get(IdentityMarker))
	f.Request.Header.Del(IdentityMarker)
	if name == "" || s.t == nil {
		return
	}
	task := s.t.flowTask(f)
	fn := s.t.identityResolve.Load()
	if task == "" || fn == nil {
		f.Response = controlResponse("identity", "This request named identity "+name+
			" but did not come from a task sandbox, so no session was added and it was not sent.")
		return
	}
	headers, err := (*fn)(task, f.Request.URL.Hostname(), name)
	if err != nil {
		f.Response = controlResponse("identity", "Not sent as identity "+name+": "+err.Error())
		return
	}
	for _, h := range headers {
		f.Request.Header.Set(h.Name, h.Value)
	}
	s.t.actors.Store(keyOf(f), name)
}

// flowActor returns, and forgets, the identity f was sent as.
func (t *Traffic) flowActor(f *mproxy.Flow) string {
	if f == nil {
		return ""
	}
	if v, ok := t.actors.LoadAndDelete(keyOf(f)); ok {
		return v.(string)
	}
	return ""
}
