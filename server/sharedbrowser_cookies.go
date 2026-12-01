package server

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
)

// sbCookie is the subset of a CDP cookie the identity bridge reads/writes.
type sbCookie struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Domain string `json:"domain"`
}

// GetCookies returns the live shared-browser session's cookies for host as a
// Cookie-header string ("a=1; b=2", sorted). host may be a scheme://host[:port]
// or a bare host. This is how browser_harvest pulls a logged-in session into an
// identity: the operator/agent signs in as a role in the browser, then harvests
// the resulting cookies into that identity's sealed parts.
func (b *sharedBrowser) GetCookies(ctx context.Context, host string) (string, error) {
	b.mu.Lock()
	conn := b.conn
	b.mu.Unlock()
	if conn == nil {
		return "", errors.New("the shared browser is not running")
	}
	raw, err := conn.Call(ctx, "", "Storage.getCookies", map[string]any{})
	if err != nil {
		return "", err
	}
	var r struct {
		Cookies []sbCookie `json:"cookies"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return "", err
	}
	want := cookieHostOnly(host)
	jar := map[string]string{}
	for _, c := range r.Cookies {
		if cookieDomainMatches(c.Domain, want) {
			jar[c.Name] = c.Value
		}
	}
	if len(jar) == 0 {
		return "", nil
	}
	names := make([]string, 0, len(jar))
	for k := range jar {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, k := range names {
		parts = append(parts, k+"="+jar[k])
	}
	return strings.Join(parts, "; "), nil
}

// SetCookies injects a Cookie-header string ("a=1; b=2") into the live shared
// browser for host (CDP Storage.setCookies) — browser_seed resuming an
// identity's session without re-login.
func (b *sharedBrowser) SetCookies(ctx context.Context, host, cookie string) error {
	cookie = strings.TrimSpace(cookie)
	if cookie == "" {
		return nil
	}
	b.mu.Lock()
	conn := b.conn
	b.mu.Unlock()
	if conn == nil {
		return errors.New("the shared browser is not running")
	}
	dom := cookieHostOnly(host)
	var cookies []map[string]any
	for _, part := range strings.Split(cookie, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 || strings.TrimSpace(kv[0]) == "" {
			continue
		}
		cookies = append(cookies, map[string]any{
			"name":   strings.TrimSpace(kv[0]),
			"value":  strings.TrimSpace(kv[1]),
			"domain": dom,
			"path":   "/",
		})
	}
	if len(cookies) == 0 {
		return nil
	}
	_, err := conn.Call(ctx, "", "Storage.setCookies", map[string]any{"cookies": cookies})
	return err
}

// cookieHostOnly strips scheme, path and port from a host or URL.
func cookieHostOnly(h string) string {
	h = strings.TrimSpace(h)
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexByte(h, '/'); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		if _, err := strconv.Atoi(h[i+1:]); err == nil {
			h = h[:i]
		}
	}
	return strings.ToLower(h)
}

// cookieDomainMatches reports whether a cookie's domain applies to host.
func cookieDomainMatches(cookieDomain, host string) bool {
	d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(cookieDomain), "."))
	if d == "" || host == "" {
		return false
	}
	return host == d || strings.HasSuffix(host, "."+d)
}
