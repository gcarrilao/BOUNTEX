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
	"github.com/Autumn-27/artex/sandbox"
	"github.com/golang-jwt/jwt/v5"
)

// GET /api/ext/context?url=<tab url>[&task=<id>] — what the capture extension
// shows when the operator opens it on a tab: every live task with whether the
// tab's host is in its scope, the task to record for (the one asked, else the
// first whose scope holds the host), and that task's test accounts, each with
// the state of the identity recorded for it. Passwords never leave the server.
func (s *Server) extContext(w http.ResponseWriter, r *http.Request) {
	host := ""
	if u, err := url.Parse(r.URL.Query().Get("url")); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		host = u.Hostname()
	}
	want := strings.TrimSpace(r.URL.Query().Get("task"))

	type taskRow struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Status  string `json:"status"`
		InScope bool   `json:"in_scope"`
	}
	tasks := []taskRow{}
	selected := ""
	for _, t := range s.m.List() {
		status := s.resolvedTaskStatus(t)
		if status == "done" || status == "failed" {
			continue
		}
		in := host != "" && s.taskHasHost(t.ID, host)
		tasks = append(tasks, taskRow{ID: t.ID, Name: taskDTO(t, status).Name, Status: status, InScope: in})
		if want == t.ID || (want == "" && in && selected == "") {
			selected = t.ID
		}
	}
	out := map[string]any{"host": host, "tasks": tasks, "task": selected}
	if selected != "" {
		tid, _ := parseTaskID(selected)
		accounts, others, err := s.extAccounts(tid)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		out["accounts"], out["other_identities"] = accounts, others
		out["console_url"] = "/function/tasks/detail?id=" + selected
	}
	writeJSON(w, 200, out)
}

func (s *Server) taskHasHost(taskID, host string) bool {
	info := taskSandboxRunInfo(s.m.pg, "", taskID)
	if len(info.ScopeDomains) == 0 && len(info.ScopeCIDRs) == 0 {
		return false
	}
	pol, err := sandbox.NewEgressPolicy(taskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	return err == nil && pol.HostInScope(host)
}

// extAccounts pairs each test account with its identity (the one linked by
// credential_id); identities linked to no account come back apart.
func (s *Server) extAccounts(tid int64) ([]map[string]any, []map[string]any, error) {
	creds, err := s.m.pg.TaskCredentials(tid)
	if err != nil {
		return nil, nil, err
	}
	idents, err := s.m.pg.Identities(tid)
	if err != nil {
		return nil, nil, err
	}
	byCred := map[int64]db.Identity{}
	for _, id := range idents {
		if id.CredentialID != nil {
			byCred[*id.CredentialID] = id
		}
	}
	accounts := make([]map[string]any, 0, len(creds))
	for _, c := range creds {
		a := taskCredentialDTO(c)
		if id, ok := byCred[c.ID]; ok {
			a["identity"] = extIdentityDTO(id)
		} else {
			a["identity_name"] = identityNameFor(c, idents)
		}
		accounts = append(accounts, a)
	}
	others := []map[string]any{}
	for _, id := range idents {
		if id.CredentialID == nil {
			others = append(others, extIdentityDTO(id))
		}
	}
	return accounts, others, nil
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
