package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	identpkg "github.com/Autumn-27/artex/identity"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

// Ingest caps: a browser tab can produce a burst of entries, but the ingest
// path is meant for deliberate operator captures, not bulk sync. Bodies are
// truncated server-side as a second line of defense behind the extension's
// own caps.
const (
	maxIngestBatch    = 50
	maxIngestBodySize = 256 << 10 // 256 KiB per body
)

// ingestTraffic accepts exchanges captured outside the MITM proxy (currently
// the browser extension) into the global traffic store, so operator-driven
// authenticated browsing becomes evidence the same way proxy traffic is.
//
// With task, the exchanges are attributed to that task. With task and
// identity too, the operator's logged-in session becomes that task identity:
// the session material (Authorization, Cookie, Set-Cookie) of the batch's
// in-scope requests is written to the identity, so the agents can act as it
// (authz_matrix, identity_*) without the LLM ever picking the request.
func (s *Server) ingestTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 503, "traffic store is not available")
		return
	}
	var req struct {
		Exchanges []traffic.ExternalExchange `json:"exchanges"`
		Task      string                     `json:"task"`
		// Program records for a program instead of one task: the exchanges
		// are attributed to it and the session becomes the program's, pushed
		// to every live task launched from it.
		Program  string `json:"program"`
		Identity string `json:"identity"`
		// CredentialID names the test account the operator is logged in as;
		// it wins over Identity and links the identity to that account.
		CredentialID int64 `json:"credential_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(req.Exchanges) == 0 {
		writeErr(w, 400, "empty exchanges")
		return
	}
	if len(req.Exchanges) > maxIngestBatch {
		writeErr(w, 400, "too many exchanges in one batch")
		return
	}
	req.Task, req.Identity = strings.TrimSpace(req.Task), strings.TrimSpace(req.Identity)
	if strings.TrimSpace(req.Program) != "" {
		s.ingestForProgram(w, tr, req.Program, req.CredentialID, req.Exchanges)
		return
	}
	if (req.Identity != "" || req.CredentialID != 0) && req.Task == "" {
		writeErr(w, 400, "identity needs a task")
		return
	}
	var t *Task
	if req.Task != "" {
		var ok bool
		if t, ok = s.m.Task(req.Task); !ok {
			writeErr(w, 404, "task "+req.Task+" not found")
			return
		}
	}
	var credID *int64
	if t != nil && req.CredentialID != 0 {
		tid, _ := parseTaskID(t.ID)
		name, err := s.identityForCredential(tid, req.CredentialID)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		req.Identity, credID = name, &req.CredentialID
	}

	ingested, failed := 0, 0
	for i := range req.Exchanges {
		e := &req.Exchanges[i]
		e.RequestBody = truncateBody(e.RequestBody)
		e.ResponseBody = truncateBody(e.ResponseBody)
		e.TaskID = req.Task
		if err := tr.RecordExternal(*e); err != nil {
			failed++
			continue
		}
		ingested++
	}
	out := map[string]any{"ingested": ingested, "failed": failed}
	if t != nil && req.Identity != "" {
		res, err := s.identityFromIngest(t, req.Identity, credID, req.Exchanges)
		if err != nil {
			out["identity_error"] = err.Error()
		} else if res != nil {
			out["identity"] = res
		}
	}
	writeJSON(w, 200, out)
}

// ingestForProgram is the program side of ingestTraffic.
func (s *Server) ingestForProgram(w http.ResponseWriter, tr *traffic.Traffic, program string, credID int64, exs []traffic.ExternalExchange) {
	cid, ok := trimProgram(program)
	if !ok {
		writeErr(w, 400, "invalid program id")
		return
	}
	if c, err := s.companyStore().GetCompany(cid); err != nil || c == nil {
		writeErr(w, 404, "program "+program+" not found")
		return
	}
	if credID != 0 {
		if _, err := s.programIdentityName(cid, credID); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	ingested, failed := 0, 0
	for i := range exs {
		e := &exs[i]
		e.RequestBody = truncateBody(e.RequestBody)
		e.ResponseBody = truncateBody(e.ResponseBody)
		e.TaskID = programOwner(cid)
		if err := tr.RecordExternal(*e); err != nil {
			failed++
			continue
		}
		ingested++
	}
	out := map[string]any{"ingested": ingested, "failed": failed}
	if credID != 0 {
		res, err := s.programIdentityFromIngest(cid, credID, exs)
		if err != nil {
			out["identity_error"] = err.Error()
		} else if res != nil {
			out["identity"] = res
		}
	}
	writeJSON(w, 200, out)
}

// identityFromIngest updates the named identity of t from the session
// material of the batch's in-scope requests. A request carrying Authorization
// wins over cookie-only ones (an SPA's API call over its page loads), and the
// latest of the chosen kind is used; its host becomes the identity's host.
// Cookies merge into the identity's jar, so a later page that sends only part
// of the cookies does not drop the rest. Nothing in scope with session
// material leaves the identity as it is (nil result).
func (s *Server) identityFromIngest(t *Task, name string, credID *int64, exs []traffic.ExternalExchange) (map[string]any, error) {
	info := taskSandboxRunInfo(s.m.pg, "", t.ID)
	pol, err := sandbox.NewEgressPolicy(t.ID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		return nil, err
	}
	var pick, pickCookie *sessionSeen
	for _, e := range exs {
		u, err := url.Parse(e.URL)
		if err != nil || u.Host == "" || !pol.HostInScope(u.Hostname()) {
			continue
		}
		p := identpkg.PartsFromHeads(rawHead(e.RequestHeaders), rawHead(e.ResponseHeaders))
		seen := &sessionSeen{origin: u.Scheme + "://" + u.Host, parts: p}
		switch {
		case p.Bearer != "" || p.Headers["Authorization"] != "":
			pick = seen
		case p.Cookie != "":
			pickCookie = seen
		}
	}
	tid, err := parseTaskID(t.ID)
	if err != nil {
		return nil, err
	}
	prev, prevErr := s.m.pg.Identity(tid, name)
	if pick == nil {
		// Cookie-only: do not replace an API identity (bearer) with a page's cookies.
		if pickCookie == nil || (prevErr == nil && prev.Parts.Bearer != "") {
			return nil, nil
		}
		pick = pickCookie
	}
	in := db.IdentityInput{Name: name, Host: pick.origin, Parts: pick.parts, Source: "user",
		Note: "operator browser session (traffic capture extension)", CredentialID: credID}
	if prevErr == nil {
		if prev.Host == pick.origin {
			in.Parts.Cookie = mergeCookies(prev.Parts.Cookie, pick.parts.Cookie)
			if in.Parts.Bearer == "" {
				in.Parts.Bearer = prev.Parts.Bearer
			}
		}
		in.AuthCheck = prev.AuthCheck
		if in.CredentialID == nil {
			in.CredentialID = prev.CredentialID
		}
		// The pinned principal stays only while the session is the same one; a
		// new bearer may be another account, which the agent re-derives.
		if in.Parts.Bearer == prev.Parts.Bearer {
			in.PrincipalKind, in.PrincipalKey = prev.PrincipalKind, prev.PrincipalKey
		}
	}
	ident, err := s.m.pg.UpsertIdentity(tid, in)
	if err != nil {
		return nil, err
	}
	return extIdentityDTO(ident), nil
}

type sessionSeen struct {
	origin string
	parts  db.IdentityParts
}

// rawHead renders captured headers as "Key: Value" lines for the identity
// parser. A value holding several lines (Chrome joins repeated Set-Cookie
// headers with "\n") becomes one line per value.
func rawHead(h map[string]string) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		for _, v := range strings.Split(h[k], "\n") {
			if v = strings.TrimSpace(v); v != "" {
				b.WriteString(k + ": " + v + "\n")
			}
		}
	}
	return b.String()
}

// mergeCookies overlays next on prev ("a=1; b=2" form), keeping prev's order.
func mergeCookies(prev, next string) string {
	type kv struct{ k, v string }
	var order []kv
	idx := map[string]int{}
	add := func(s string) {
		for _, part := range strings.Split(s, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok || k == "" {
				continue
			}
			if i, seen := idx[k]; seen {
				order[i].v = v
				continue
			}
			idx[k] = len(order)
			order = append(order, kv{k, v})
		}
	}
	add(prev)
	add(next)
	parts := make([]string, 0, len(order))
	for _, c := range order {
		parts = append(parts, c.k+"="+c.v)
	}
	return strings.Join(parts, "; ")
}

func truncateBody(s string) string {
	if len(s) <= maxIngestBodySize {
		return s
	}
	return s[:maxIngestBodySize] + "\n... [truncated by ingest]"
}
