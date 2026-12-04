package server

import (
	"fmt"
	"net/url"
	"strings"

	identpkg "github.com/Autumn-27/artex/identity"
	"github.com/Autumn-27/artex/traffic"
	"golang.org/x/net/publicsuffix"
)

// identityHeadersFor resolves X-Bountex-Identity for the recording proxy: the
// session headers of the task's identity, for a request to host. A session is
// only sent to the site it belongs to (same registrable domain as the
// identity's host): never to another site, even an in-scope one.
func (s *Server) identityHeadersFor(task, host, name string) ([]traffic.ReplayHeader, error) {
	tid, err := parseTaskID(task)
	if err != nil {
		return nil, err
	}
	id, err := s.m.pg.Identity(tid, name)
	if err != nil {
		return nil, fmt.Errorf("this task has no identity named %q (identity_list shows them)", name)
	}
	idHost := id.Host
	if u, err := url.Parse(id.Host); err == nil && u.Hostname() != "" {
		idHost = u.Hostname()
	}
	if !sameSite(host, idHost) {
		return nil, fmt.Errorf("identity %q is a session for %s, and %s is another site", name, idHost, host)
	}
	if s.sessions != nil {
		if at, ended := s.sessions.expiredAt(task, name, id.UpdatedAt); ended {
			return nil, sessionEndedError(name, at)
		}
	}
	headers := identpkg.PartHeaders(id.Parts)
	if len(headers) == 0 {
		return nil, fmt.Errorf("identity %q has no session (cookies, token or headers) recorded yet", name)
	}
	return headers, nil
}

// sameSite reports whether a and b share a registrable domain (eTLD+1).
func sameSite(a, b string) bool {
	a, b = strings.ToLower(strings.TrimSuffix(a, ".")), strings.ToLower(strings.TrimSuffix(b, "."))
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	ra, errA := publicsuffix.EffectiveTLDPlusOne(a)
	rb, errB := publicsuffix.EffectiveTLDPlusOne(b)
	return errA == nil && errB == nil && ra == rb
}
