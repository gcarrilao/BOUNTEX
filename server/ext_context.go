package server

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/golang-jwt/jwt/v5"
)

// GET /api/ext/context?url=<tab url>[&program=<id>] — what the capture
// extension shows when the operator opens it on a tab: every program with
// whether the tab's host is in its scope, the program to record for (the one
// asked, else the first whose scope holds the host), and its test accounts,
// each with the state of the session recorded for it. Passwords never leave
// the server (program_ingest.go).
func (s *Server) extContext(w http.ResponseWriter, r *http.Request) {
	host := ""
	if u, err := url.Parse(r.URL.Query().Get("url")); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		host = u.Hostname()
	}
	out, err := s.extProgramContext(host, strings.TrimSpace(r.URL.Query().Get("program")))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func extIdentityDTO(id db.Identity) map[string]any {
	auth := "cookie"
	switch {
	case id.Parts.Bearer != "":
		auth = "bearer"
	case id.Parts.Headers["Authorization"] != "":
		auth = "authorization"
	case id.Parts.Cookie == "":
		auth = "none"
	}
	out := map[string]any{"name": id.Name, "host": id.Host, "auth": auth, "live": id.Live,
		"source": id.Source, "updated_at": id.UpdatedAt}
	if exp := sessionExpiry(id.Parts); exp != nil {
		out["expires_at"] = *exp
	}
	return out
}

// sessionExpiry is the earliest exp of the JWTs the session carries (bearer,
// Authorization header, cookie values), nil when none is a JWT with exp.
func sessionExpiry(p db.IdentityParts) *time.Time {
	cands := []string{p.Bearer, strings.TrimPrefix(p.Headers["Authorization"], "Bearer ")}
	for _, c := range strings.Split(p.Cookie, ";") {
		if _, v, ok := strings.Cut(strings.TrimSpace(c), "="); ok {
			cands = append(cands, v)
		}
	}
	var best *time.Time
	for _, tok := range cands {
		if strings.Count(tok, ".") != 2 {
			continue
		}
		claims := jwt.RegisteredClaims{}
		if _, _, err := jwt.NewParser().ParseUnverified(tok, &claims); err != nil || claims.ExpiresAt == nil {
			continue
		}
		if t := claims.ExpiresAt.Time; best == nil || t.Before(*best) {
			best = &t
		}
	}
	return best
}

var identNameJunk = regexp.MustCompile(`[^a-z0-9_-]+`)

// identityNameFor is the identity name an account records into: its role note
// ("attacker", "victim"), else the username's local part, made unique among the
// task's identities that belong to other accounts.
func identityNameFor(c db.TaskCredential, idents []db.Identity) string {
	base := strings.ToLower(strings.TrimSpace(c.Note))
	if base == "" || len(base) > 24 {
		base, _, _ = strings.Cut(strings.ToLower(c.Username), "@")
	}
	base = strings.Trim(identNameJunk.ReplaceAllString(base, "-"), "-")
	if base == "" {
		base = "account-" + strconv.FormatInt(c.ID, 10)
	}
	taken := func(n string) bool {
		for _, id := range idents {
			// An unlinked identity of that name (an agent's login as this
			// role) is adopted: the recording links it to the account.
			if id.Name == n && id.CredentialID != nil && *id.CredentialID != c.ID {
				return true
			}
		}
		return false
	}
	name := base
	for i := 2; taken(name); i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	return name
}

// identityForCredential resolves the identity an ingest for account cid writes:
// the one already linked to it, else a fresh name derived from the account.
func (s *Server) identityForCredential(tid, cid int64) (string, error) {
	creds, err := s.m.pg.TaskCredentials(tid)
	if err != nil {
		return "", err
	}
	idents, err := s.m.pg.Identities(tid)
	if err != nil {
		return "", err
	}
	for _, id := range idents {
		if id.CredentialID != nil && *id.CredentialID == cid {
			return id.Name, nil
		}
	}
	for _, c := range creds {
		if c.ID == cid {
			return identityNameFor(c, idents), nil
		}
	}
	return "", fmt.Errorf("test account %d is not in this task", cid)
}
