package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Session refresh: targets rotate the session cookie they handed out (ASP.NET
// re-issues its auth ticket on a sliding expiration, load balancers re-pin on
// every answer). The recording proxy hands every Set-Cookie answered to a
// request sent as an identity (X-Bountex-Identity) to noteSessionCookies; the
// new values are merged into that identity — of the task, of its program, and
// of the program's other tasks — so the session keeps working past the life of
// the cookie the operator recorded. When the target clears a cookie the
// identity holds, the session is over: the proxy then refuses to send as that
// identity with a clear "re-login" message instead of letting every request
// come back as an anonymous 401.

const sessionFlushEvery = 10 * time.Second

type sessionKey struct{ task, name string }

type sessionUpdate struct {
	host    string
	set     map[string]string // cookie name -> latest value
	cleared map[string]bool   // cookie names the target deleted
	status  int
	at      time.Time
}

type sessionRefresher struct {
	mu      sync.Mutex
	pending map[sessionKey]*sessionUpdate
	// expired: identities whose session the target ended, and when. The mark
	// holds until the identity is saved again after it (a new recording).
	expired map[sessionKey]time.Time
}

func newSessionRefresher() *sessionRefresher {
	return &sessionRefresher{pending: map[sessionKey]*sessionUpdate{}, expired: map[sessionKey]time.Time{}}
}

// note is the proxy hook: it only parses and queues (it runs on the response
// path of the MITM).
func (r *sessionRefresher) note(task, name, host string, setCookies []string, status int) {
	if task == "" || name == "" {
		return
	}
	set, cleared := parseSetCookies(setCookies, time.Now())
	if len(set) == 0 && len(cleared) == 0 {
		return
	}
	k := sessionKey{task, name}
	r.mu.Lock()
	defer r.mu.Unlock()
	u := r.pending[k]
	if u == nil {
		u = &sessionUpdate{set: map[string]string{}, cleared: map[string]bool{}}
		r.pending[k] = u
	}
	u.host, u.status, u.at = host, status, time.Now()
	for n, v := range set {
		u.set[n] = v
		delete(u.cleared, n)
	}
	for n := range cleared {
		u.cleared[n] = true
		delete(u.set, n)
	}
}

// parseSetCookies splits Set-Cookie headers into values to keep and names the
// target deleted (empty value, Max-Age<0, or an Expires in the past).
func parseSetCookies(headers []string, now time.Time) (set map[string]string, cleared map[string]bool) {
	set, cleared = map[string]string{}, map[string]bool{}
	for _, c := range (&http.Response{Header: http.Header{"Set-Cookie": headers}}).Cookies() {
		if c.Name == "" {
			continue
		}
		if c.Value == "" || c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(now)) {
			cleared[c.Name] = true
			continue
		}
		set[c.Name] = c.Value
	}
	return set, cleared
}

// expiredAt reports when the target ended identity name's session in task,
// if it did and nothing was recorded since.
func (r *sessionRefresher) expiredAt(task, name string, updated time.Time) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	at, ok := r.expired[sessionKey{task, name}]
	if !ok {
		return time.Time{}, false
	}
	if updated.After(at) {
		delete(r.expired, sessionKey{task, name})
		return time.Time{}, false
	}
	return at, true
}

func (s *Server) runSessionRefresh(ctx context.Context) {
	t := time.NewTicker(sessionFlushEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.flushSessionRefresh()
		}
	}
}

func (s *Server) flushSessionRefresh() {
	r := s.sessions
	if r == nil || s.m.pg == nil {
		return
	}
	r.mu.Lock()
	batch := r.pending
	r.pending = map[sessionKey]*sessionUpdate{}
	r.mu.Unlock()
	keys := make([]sessionKey, 0, len(batch))
	for k := range batch {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].task+keys[i].name < keys[j].task+keys[j].name })
	for _, k := range keys {
		if err := s.applySessionUpdate(k, batch[k]); err != nil {
			slog.Warn("[session-refresh] update failed", "task", k.task, "identity", k.name, "err", err)
		}
	}
}

func (s *Server) applySessionUpdate(k sessionKey, u *sessionUpdate) error {
	tid, err := parseTaskID(k.task)
	if err != nil {
		return err
	}
	id, err := s.m.pg.Identity(tid, k.name)
	if err != nil {
		return err
	}
	idHost := id.Host
	if pu, err := url.Parse(id.Host); err == nil && pu.Hostname() != "" {
		idHost = pu.Hostname()
	}
	if !sameSite(u.host, idHost) {
		return nil
	}
	if _, ended := s.sessions.expiredAt(k.task, k.name, id.UpdatedAt); ended {
		return nil // already over: a late load-balancer cookie must not revive it
	}
	held := cookieNames(id.Parts.Cookie)
	var ended []string
	for n := range u.cleared {
		if held[n] && !transientCookie(n) {
			ended = append(ended, n)
		}
	}
	if len(ended) > 0 {
		// The target ended the session it issued: keep the cookies as they
		// were (the operator can see what was sent) and stop sending them.
		sort.Strings(ended)
		s.sessions.mu.Lock()
		s.sessions.expired[k] = u.at
		s.sessions.mu.Unlock()
		_ = s.m.pg.SetIdentityLive(tid, k.name, false)
		slog.Info("[session-refresh] target ended the session", "task", k.task, "identity", k.name, "cookies", strings.Join(ended, ","), "status", u.status)
		return nil
	}
	next := mergeCookies(id.Parts.Cookie, cookieString(u.set))
	if next == id.Parts.Cookie {
		return nil
	}
	parts := id.Parts
	parts.Cookie = next
	if _, err := s.m.pg.UpsertIdentity(tid, db.IdentityInput{Name: id.Name, Host: id.Host, Parts: parts,
		PrincipalKind: id.PrincipalKind, PrincipalKey: id.PrincipalKey, AuthCheck: id.AuthCheck,
		CredentialID: id.CredentialID, Source: id.Source}); err != nil {
		return err
	}
	s.refreshProgramSession(k.task, id.Name, u.set)
	return nil
}

// refreshProgramSession carries the new cookie values to the program session
// of the same name and to the program's other tasks, so the next task (and
// the ones running) start from the live session, not the recorded one.
func (s *Server) refreshProgramSession(task, name string, set map[string]string) {
	t, ok := s.m.Task(task)
	if !ok {
		return
	}
	add := cookieString(set)
	for _, cid := range t.lifecycleSnapshot().CompanyIDs {
		idents, err := s.m.pg.ProgramIdentities(cid)
		if err != nil {
			continue
		}
		for _, pid := range idents {
			if pid.Name != name {
				continue
			}
			pid.Parts.Cookie = mergeCookies(pid.Parts.Cookie, add)
			pid.Note = ""
			if _, err := s.m.pg.UpsertProgramIdentity(cid, pid); err != nil {
				slog.Warn("[session-refresh] program session", "program", cid, "identity", name, "err", err)
			}
		}
		tids, err := s.m.pg.ProgramTaskIDs(cid)
		if err != nil {
			continue
		}
		for _, other := range tids {
			if strconv.FormatInt(other, 10) == task {
				continue
			}
			oid, err := s.m.pg.Identity(other, name)
			if err != nil {
				continue
			}
			parts := oid.Parts
			parts.Cookie = mergeCookies(parts.Cookie, add)
			if parts.Cookie == oid.Parts.Cookie {
				continue
			}
			_, _ = s.m.pg.UpsertIdentity(other, db.IdentityInput{Name: oid.Name, Host: oid.Host, Parts: parts,
				PrincipalKind: oid.PrincipalKind, PrincipalKey: oid.PrincipalKey, AuthCheck: oid.AuthCheck,
				CredentialID: oid.CredentialID, Source: oid.Source})
		}
	}
}

// transientCookie: cookies a site clears in the normal course of a live
// session — flash messages, anti-forgery and CSRF tokens, OIDC probes and
// correlation/nonce cookies, load-balancer pins, analytics. Their deletion
// does not end the session (ASP.NET clears TempData after every read).
func transientCookie(name string) bool {
	n := strings.ToLower(name)
	for _, p := range []string{"tempdata", "antiforgery", "csrf", "xsrf", "idsrv.probe", "correlation", "nonce",
		"flash", "returnurl", "awsalb", "arraffinity", "__cf", "_cf", "cf_", "_ga", "_gid", "ajs_", "optimizely", "intercom"} {
		if strings.Contains(n, p) {
			return true
		}
	}
	return false
}

func cookieNames(jar string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(jar, ";") {
		if k, _, ok := strings.Cut(strings.TrimSpace(part), "="); ok && k != "" {
			out[k] = true
		}
	}
	return out
}

func cookieString(set map[string]string) string {
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, n+"="+set[n])
	}
	return strings.Join(parts, "; ")
}

// sessionEndedError is the resolver's refusal for an identity whose session
// the target ended.
func sessionEndedError(name string, at time.Time) error {
	return fmt.Errorf("the target ended identity %q's session at %s (it cleared the session cookie): "+
		"requests as %s would go out logged out. Ask the operator to log the account in again with the capture "+
		"extension (operator_question); the new session is picked up automatically", name, at.UTC().Format("15:04:05 UTC"), name)
}
