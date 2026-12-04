package server

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	identpkg "github.com/Autumn-27/artex/identity"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

// programOwner is the traffic attribution of exchanges recorded for a program
// (exchanges.task_id holds "program:<id>"; tasks hold their numeric id).
func programOwner(cid int64) string { return "program:" + strconv.FormatInt(cid, 10) }

// pickSession chooses the session material of a batch, among in-scope
// requests: the latest Bearer token, else the latest cookies, else the latest
// other Authorization. A non-Bearer Authorization sent from a browser page is
// usually a public client key (Segment's "Basic <writeKey>" on every page of
// rev.com), not the user's session, so it only counts when nothing else does.
// bearer reports whether the pick is a Bearer session.
func pickSession(pol *sandbox.EgressPolicy, exs []traffic.ExternalExchange) (pick *sessionSeen, bearer bool) {
	var withBearer, withCookie, withAuth *sessionSeen
	for _, e := range exs {
		u, err := url.Parse(e.URL)
		if err != nil || u.Host == "" || !pol.HostInScope(u.Hostname()) {
			continue
		}
		p := identpkg.PartsFromHeads(rawHead(e.RequestHeaders), rawHead(e.ResponseHeaders))
		seen := &sessionSeen{origin: u.Scheme + "://" + u.Host, parts: p}
		switch {
		case p.Bearer != "":
			withBearer = seen
		case p.Cookie != "":
			withCookie = seen
		case p.Headers["Authorization"] != "":
			withAuth = seen
		}
	}
	switch {
	case withBearer != nil:
		return withBearer, true
	case withCookie != nil:
		return withCookie, false
	}
	return withAuth, false
}

// programIdentityName is the session name an account records into: the one
// already linked to it, else derived from its role note or username.
func (s *Server) programIdentityName(cid, credID int64) (string, error) {
	creds, err := s.m.pg.ProgramCredentials(cid)
	if err != nil {
		return "", err
	}
	idents, err := s.m.pg.ProgramIdentities(cid)
	if err != nil {
		return "", err
	}
	for _, id := range idents {
		if id.CredentialID != nil && *id.CredentialID == credID {
			return id.Name, nil
		}
	}
	// identityNameFor works on task shapes; map the program's onto them.
	var asTask []db.Identity
	for _, id := range idents {
		asTask = append(asTask, db.Identity{Name: id.Name, CredentialID: id.CredentialID})
	}
	for _, c := range creds {
		if c.ID == credID {
			return identityNameFor(db.TaskCredential{ID: c.ID, Username: c.Username, Note: c.Note}, asTask), nil
		}
	}
	return "", fmt.Errorf("test account %d is not in this program", credID)
}

// programIdentityFromIngest updates the program session of account credID from
// a recorded batch, then pushes it to the program's live tasks. Same rules as
// the task path: a Bearer token wins over cookies, cookies merge, a cookie-only batch never
// replaces an API session.
func (s *Server) programIdentityFromIngest(cid, credID int64, exs []traffic.ExternalExchange) (map[string]any, error) {
	name, err := s.programIdentityName(cid, credID)
	if err != nil {
		return nil, err
	}
	pol, err := s.programPolicy(cid)
	if err != nil {
		return nil, err
	}
	pick, bearer := pickSession(pol, exs)
	if pick == nil {
		return nil, nil
	}
	var prev *db.ProgramIdentity
	if idents, err := s.m.pg.ProgramIdentities(cid); err == nil {
		for i := range idents {
			if idents[i].Name == name {
				prev = &idents[i]
			}
		}
	}
	if !bearer && prev != nil && prev.Parts.Bearer != "" {
		return nil, nil
	}
	next := db.ProgramIdentity{Name: name, Host: pick.origin, Parts: pick.parts, CredentialID: &credID,
		Note: "operator browser session (capture extension)"}
	if prev != nil && prev.Host == pick.origin {
		next.Parts.Cookie = mergeCookies(prev.Parts.Cookie, pick.parts.Cookie)
		if next.Parts.Bearer == "" {
			next.Parts.Bearer = prev.Parts.Bearer
		}
	}
	saved, err := s.m.pg.UpsertProgramIdentity(cid, next)
	if err != nil {
		return nil, err
	}
	s.pushProgramAccounts(cid)
	return programIdentityDTO(saved), nil
}

// extProgramContext is /api/ext/context for programs: every program with
// whether the tab's host is in its scope, the selected one (asked, else the
// first in scope) and its accounts with the state of their sessions.
func (s *Server) extProgramContext(host, want string) (map[string]any, error) {
	list, err := s.companyStore().ListCompanies()
	if err != nil {
		return nil, err
	}
	type row struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		InScope bool   `json:"in_scope"`
	}
	programs := []row{}
	selected := ""
	for _, c := range list {
		id := strconv.FormatInt(c.ID, 10)
		in := false
		if host != "" {
			if pol, err := s.programPolicy(c.ID); err == nil {
				in = pol.HostInScope(host)
			}
		}
		programs = append(programs, row{ID: id, Name: c.Name, InScope: in})
		if want == id || (want == "" && in && selected == "") {
			selected = id
		}
	}
	out := map[string]any{"host": host, "programs": programs, "program": selected}
	if selected == "" {
		return out, nil
	}
	cid, _ := strconv.ParseInt(selected, 10, 64)
	accounts, others, err := s.programAccounts(cid)
	if err != nil {
		return nil, err
	}
	out["accounts"], out["other_identities"] = accounts, others
	out["console_url"] = "/function/programs?id=" + selected
	if ids, err := s.m.pg.ProgramTaskIDs(cid); err == nil {
		out["live_tasks"] = len(ids)
	}
	if host != "" {
		if pol, err := s.programPolicy(cid); err == nil && !pol.HostInScope(host) {
			out["host_out_of_scope"] = true
		}
	}
	return out, nil
}

// trimProgram parses the ingest "program" field.
func trimProgram(v string) (int64, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil && n > 0
}
