package identity

import (
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// PartsFromHeads mints an identity's sealed parts from a captured logged-in
// exchange (identity_set from_seq): the request's Cookie + Authorization — what
// the client sent AS the account — with any response Set-Cookie merged on top,
// since a login response often sets the very session cookie. Nothing is sent;
// this is pure parsing of the raw head blocks (EvidenceExchange.ReqHead/RespHead).
func PartsFromHeads(reqHead, respHead string) db.IdentityParts {
	var p db.IdentityParts

	if auth := headerValue(reqHead, "Authorization"); auth != "" {
		if tok := strings.TrimSpace(trimBearer(auth)); tok != "" && !strings.EqualFold(tok, auth) {
			p.Bearer = tok
		} else {
			// Not a Bearer token (Basic, custom): keep it verbatim as a header.
			p.Headers = setHeader(p.Headers, "Authorization", auth)
		}
	}

	jar := parseCookiePairs(headerValue(reqHead, "Cookie"))
	for _, sc := range headerValues(respHead, "Set-Cookie") {
		if name, val, ok := setCookiePair(sc); ok {
			jar[name] = val
		}
	}
	if c := serializeCookies(jar); c != "" {
		p.Cookie = c
	}
	return p
}

func trimBearer(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 7 && strings.EqualFold(v[:7], "bearer ") {
		return v[7:]
	}
	return v
}

// headerValue returns the first value of the named header in a raw head block
// ("Key: Value\n" lines), case-insensitive; "" if absent.
func headerValue(head, name string) string {
	if vs := headerValues(head, name); len(vs) > 0 {
		return vs[0]
	}
	return ""
}

// headerValues returns every value of the named header, in order.
func headerValues(head, name string) []string {
	var out []string
	prefix := strings.ToLower(name) + ":"
	for _, line := range strings.Split(head, "\n") {
		line = strings.TrimRight(line, "\r")
		if len(line) < len(prefix) || !strings.EqualFold(line[:len(prefix)], prefix) {
			continue
		}
		out = append(out, strings.TrimSpace(line[len(prefix):]))
	}
	return out
}

// parseCookiePairs splits a request Cookie header ("a=1; b=2") into a map.
func parseCookiePairs(cookie string) map[string]string {
	jar := map[string]string{}
	for _, part := range strings.Split(cookie, ";") {
		if k, v, ok := splitPair(part); ok {
			jar[k] = v
		}
	}
	return jar
}

// setCookiePair extracts name=value from a Set-Cookie line (ignoring attributes
// like Path, HttpOnly after the first ';').
func setCookiePair(sc string) (name, val string, ok bool) {
	first := sc
	if i := strings.IndexByte(sc, ';'); i >= 0 {
		first = sc[:i]
	}
	return splitPair(first)
}

func splitPair(s string) (k, v string, ok bool) {
	s = strings.TrimSpace(s)
	i := strings.IndexByte(s, '=')
	if i <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
}

// serializeCookies renders a jar back to a Cookie header, sorted for determinism.
func serializeCookies(jar map[string]string) string {
	if len(jar) == 0 {
		return ""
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
	return strings.Join(parts, "; ")
}

// MergeCookies merges two Cookie-header strings ("a=1; b=2"); values in
// newCookie override oldCookie. Output is sorted for determinism. Used by
// identity_refresh to fold a login replay's fresh Set-Cookie into an identity's
// stored cookies.
func MergeCookies(oldCookie, newCookie string) string {
	jar := parseCookiePairs(oldCookie)
	for k, v := range parseCookiePairs(newCookie) {
		jar[k] = v
	}
	return serializeCookies(jar)
}

func setHeader(h map[string]string, k, v string) map[string]string {
	if h == nil {
		h = map[string]string{}
	}
	h[k] = v
	return h
}
