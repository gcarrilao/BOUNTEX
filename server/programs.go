package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/sandbox"
)

// Programs: a company is the bug bounty program or pentest engagement tasks
// are launched from. It holds everything a task inherits (scope in and out,
// rules, headers, test accounts, recorded sessions) so a task is one prompt
// away, and launching another one with a different prompt costs nothing.
//
// Inheritance is mechanical: at task creation the program's rules become task
// constraints (origin "program"), its accounts become task credentials and
// its sessions task identities; later changes to the program are pushed to
// its live tasks. Out-of-scope assets are read by the egress at each run
// (taskSandboxRunInfo) and headers by the recording proxy at each request.

const programOrigin = "program"

func (s *Server) programID(w http.ResponseWriter, r *http.Request) (int64, *db.Company, bool) {
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "database unavailable")
		return 0, nil, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid program id")
		return 0, nil, false
	}
	c, err := cs.GetCompany(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return 0, nil, false
	}
	if c == nil {
		writeErr(w, 404, "program not found")
		return 0, nil, false
	}
	return id, c, true
}

// GET /api/programs/{id}
func (s *Server) getProgram(w http.ResponseWriter, r *http.Request) {
	id, c, ok := s.programID(w, r)
	if !ok {
		return
	}
	out, err := s.programView(id, c)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) programView(id int64, c *db.Company) (map[string]any, error) {
	pg := s.m.pg
	scope, err := s.companyStore().GetScope(id)
	if err != nil {
		return nil, err
	}
	excl, err := pg.ScopeExclusions(id)
	if err != nil {
		return nil, err
	}
	rules, err := pg.ProgramRules(id)
	if err != nil {
		return nil, err
	}
	accounts, others, err := s.programAccounts(id)
	if err != nil {
		return nil, err
	}
	taskIDs, err := pg.ProgramTaskIDs(id)
	if err != nil {
		return nil, err
	}
	tasks := []map[string]any{}
	for _, tid := range taskIDs {
		if t, ok := s.m.Task(strconv.FormatInt(tid, 10)); ok {
			tasks = append(tasks, map[string]any{"id": t.ID, "name": t.Name, "status": s.resolvedTaskStatus(t)})
		}
	}
	return map[string]any{"company": c, "scope": scope, "exclusions": excl, "rules": rules,
		"accounts": accounts, "other_identities": others, "tasks": tasks}, nil
}

// programAccounts pairs each program account (password masked) with the
// session recorded for it.
func (s *Server) programAccounts(cid int64) ([]map[string]any, []map[string]any, error) {
	creds, err := s.m.pg.ProgramCredentials(cid)
	if err != nil {
		return nil, nil, err
	}
	idents, err := s.m.pg.ProgramIdentities(cid)
	if err != nil {
		return nil, nil, err
	}
	byCred := map[int64]db.ProgramIdentity{}
	for _, id := range idents {
		if id.CredentialID != nil {
			byCred[*id.CredentialID] = id
		}
	}
	accounts := []map[string]any{}
	for _, c := range creds {
		pass := ""
		if c.Password != "" {
			pass = notify.MaskedPrefix
		}
		a := map[string]any{"id": c.ID, "domain": c.Domain, "username": c.Username, "password": pass, "note": c.Note}
		if id, ok := byCred[c.ID]; ok {
			a["identity"] = programIdentityDTO(id)
		}
		accounts = append(accounts, a)
	}
	others := []map[string]any{}
	for _, id := range idents {
		if id.CredentialID == nil {
			others = append(others, programIdentityDTO(id))
		}
	}
	return accounts, others, nil
}

func programIdentityDTO(id db.ProgramIdentity) map[string]any {
	return extIdentityDTO(db.Identity{Name: id.Name, Host: id.Host, Parts: id.Parts, Live: true, Source: "user", UpdatedAt: id.UpdatedAt})
}

// PUT /api/programs/{id}/rules — replaces the rules and pushes them to the
// program's live tasks.
func (s *Server) putProgramRules(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.programID(w, r)
	if !ok {
		return
	}
	var req db.ProgramRules
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	rules, err := s.m.pg.SetProgramRules(id, req)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.invalidateProgramHeaders()
	s.syncProgramRules(id)
	writeJSON(w, 200, rules)
}

// POST /api/programs/{id}/exclusions {entries:[...], reason}
func (s *Server) addProgramExclusions(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.programID(w, r)
	if !ok {
		return
	}
	var req struct {
		Entries []string `json:"entries"`
		Reason  string   `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	added, invalid, err := s.m.pg.AddScopeExclusions(id, req.Entries, req.Reason)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if invalid == nil {
		invalid = []string{}
	}
	writeJSON(w, 200, map[string]any{"added": added, "not_a_host": invalid})
}

// DELETE /api/programs/{id}/exclusions/{eid}
func (s *Server) deleteProgramExclusion(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.programID(w, r)
	if !ok {
		return
	}
	eid, err := strconv.ParseInt(r.PathValue("eid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid exclusion id")
		return
	}
	if err := s.m.pg.DeleteScopeExclusion(id, eid); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/programs/{id}/credentials {domain, username, password, note}
func (s *Server) addProgramCredential(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.programID(w, r)
	if !ok {
		return
	}
	var req taskCredentialReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if notify.IsMasked(req.Password) {
		writeErr(w, 400, "password is a masked placeholder; enter the real password")
		return
	}
	c, err := s.m.pg.UpsertProgramCredential(id, req.Domain, req.Username, req.Password, req.Note)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.pushProgramAccounts(id)
	pass := ""
	if c.Password != "" {
		pass = notify.MaskedPrefix
	}
	writeJSON(w, 201, map[string]any{"id": c.ID, "domain": c.Domain, "username": c.Username, "password": pass, "note": c.Note})
}

// DELETE /api/programs/{id}/credentials/{cid}
func (s *Server) deleteProgramCredential(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.programID(w, r)
	if !ok {
		return
	}
	cid, err := strconv.ParseInt(r.PathValue("cid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid account id")
		return
	}
	if err := s.m.pg.DeleteProgramCredential(id, cid); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/programs/{id}/credentials/{cid}/password — the real password of one
// test account, so the capture app can autofill the login form. This deliberately
// crosses the usual "passwords never leave the server" rule: it is gated by the
// app's mTLS + OAuth, scoped to a single credential of a single program, and only
// ever returns the operator's own throwaway test-account passwords. Never logged.
func (s *Server) programCredentialPassword(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.programID(w, r)
	if !ok {
		return
	}
	cid, err := strconv.ParseInt(r.PathValue("cid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid account id")
		return
	}
	creds, err := s.m.pg.ProgramCredentials(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, c := range creds {
		if c.ID == cid {
			writeJSON(w, 200, map[string]any{"username": c.Username, "password": c.Password})
			return
		}
	}
	writeErr(w, 404, "account not found")
}

// POST /api/programs/{id}/tasks {name, goal, description, post_exploitation,
// target_gate} — launches a task from the program: linked to it (its scope),
// inheriting rules, accounts and sessions. Goal is the prompt.
func (s *Server) launchProgramTask(w http.ResponseWriter, r *http.Request) {
	id, c, ok := s.programID(w, r)
	if !ok {
		return
	}
	var req struct {
		Name             string `json:"name"`
		Goal             string `json:"goal"`
		Description      string `json:"description"`
		PostExploitation *bool  `json:"post_exploitation,omitempty"`
		TargetGate       *bool  `json:"target_gate,omitempty"`
		Mode             string `json:"mode,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Goal) == "" {
		writeErr(w, 400, "goal (the task prompt) is required")
		return
	}
	body := map[string]any{
		"name": req.Name, "goal": req.Goal, "company_ids": []int64{id},
		"description": s.programTaskDescription(id, c, req.Description),
	}
	if req.PostExploitation != nil {
		body["post_exploitation"] = *req.PostExploitation
	}
	if req.TargetGate != nil {
		body["target_gate"] = *req.TargetGate
	}
	if strings.TrimSpace(req.Mode) != "" {
		body["mode"] = req.Mode
	}
	b, _ := json.Marshal(body)
	inner := httptest.NewRequest(http.MethodPost, "/api/tasks", bytes.NewReader(b)).WithContext(r.Context())
	inner.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.createTask(rec, inner)
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

// programTaskDescription is the task description: the operator's text, else
// a line naming the program; the program notes travel as a constraint.
func (s *Server) programTaskDescription(id int64, c *db.Company, extra string) string {
	if extra = strings.TrimSpace(extra); extra != "" {
		return extra
	}
	scope, _ := s.companyStore().GetScope(id)
	var hosts []string
	for _, sc := range scope {
		if raw := strings.TrimSpace(sc.Raw); raw != "" {
			hosts = append(hosts, raw)
		}
	}
	return fmt.Sprintf("Authorized security testing of the %s program. In-scope assets: %s. Follow the program rules listed as constraints.",
		c.Name, strings.Join(hosts, ", "))
}

// inheritPrograms copies the linked programs' rules, accounts and sessions into
// a task that is about to launch.
func (s *Server) inheritPrograms(t *Task, companyIDs []int64) {
	if s.m.pg == nil || t == nil || len(companyIDs) == 0 {
		return
	}
	tid, err := parseTaskID(t.ID)
	if err != nil {
		return
	}
	for _, cid := range companyIDs {
		s.pushProgramRulesTo(cid, t)
		s.pushProgramAccountsTo(cid, tid)
	}
}

// programConstraints renders a program's rules as task constraints.
func (s *Server) programConstraints(cid int64) [][2]string {
	rules, err := s.m.pg.ProgramRules(cid)
	if err != nil {
		return nil
	}
	name := "the program"
	if c, err := s.companyStore().GetCompany(cid); err == nil && c != nil {
		name = c.Name
	}
	var out [][2]string
	if rules.Notes != "" {
		out = append(out, [2]string{"allow", "Program context (" + name + "): " + rules.Notes})
	}
	for _, v := range rules.OOSVulns {
		out = append(out, [2]string{"deny", "Out of scope for " + name + ", not accepted as a finding: " + v + ". Do not spend effort on it or report it."})
	}
	for _, v := range rules.Rules {
		out = append(out, [2]string{"deny", "Program rule (" + name + "): " + v})
	}
	for k, v := range rules.Headers {
		out = append(out, [2]string{"deny", fmt.Sprintf("Every request to %s's targets must carry the header %q: %q (the recording proxy adds it to recorded traffic; add it yourself when a tool bypasses it).", name, k, v)})
	}
	return out
}

// pushProgramRulesTo replaces t's program constraints with the current rules.
func (s *Server) pushProgramRulesTo(cid int64, t *Task) {
	if t == nil || t.Store == nil {
		return
	}
	tag := programOrigin + ":" + strconv.FormatInt(cid, 10)
	if existing, err := t.Store.ListConstraints(); err == nil {
		for _, c := range existing {
			if c.Origin == tag {
				_ = t.Store.DeleteConstraint(c.ID)
			}
		}
	}
	for _, c := range s.programConstraints(cid) {
		if _, err := t.Store.AddConstraint(c[0], c[1], tag); err != nil {
			log.Printf("[program] task %s: constraint: %v", t.ID, err)
		}
	}
}

func (s *Server) syncProgramRules(cid int64) {
	ids, err := s.m.pg.ProgramTaskIDs(cid)
	if err != nil {
		return
	}
	for _, tid := range ids {
		if t, ok := s.m.Task(strconv.FormatInt(tid, 10)); ok {
			s.pushProgramRulesTo(cid, t)
		}
	}
}

// pushProgramAccountsTo upserts the program's accounts as task credentials and
// its sessions as task identities linked to them.
func (s *Server) pushProgramAccountsTo(cid, tid int64) {
	pg := s.m.pg
	creds, err := pg.ProgramCredentials(cid)
	if err != nil {
		return
	}
	taskCred := map[int64]int64{} // program credential id -> task credential id
	existing, _ := pg.TaskCredentials(tid)
	for _, c := range creds {
		// An account without a password ("register it") must not wipe the
		// password an agent recorded after registering it.
		if c.Password == "" {
			found := false
			for _, e := range existing {
				if strings.EqualFold(e.Domain, c.Domain) && strings.EqualFold(e.Username, c.Username) {
					taskCred[c.ID], found = e.ID, true
				}
			}
			if found {
				continue
			}
		}
		tc, err := pg.UpsertTaskCredential(tid, db.TaskCredentialInput{Domain: c.Domain, Username: c.Username,
			Password: c.Password, Source: "user", Note: c.Note})
		if err != nil {
			log.Printf("[program] task %d: account %s: %v", tid, c.Username, err)
			continue
		}
		taskCred[c.ID] = tc.ID
	}
	idents, err := pg.ProgramIdentities(cid)
	if err != nil {
		return
	}
	for _, id := range idents {
		in := db.IdentityInput{Name: id.Name, Host: id.Host, Parts: id.Parts, Source: "user",
			Note: "operator session recorded for the program"}
		if id.CredentialID != nil {
			if tc, ok := taskCred[*id.CredentialID]; ok {
				in.CredentialID = &tc
			}
		}
		if prev, err := pg.Identity(tid, id.Name); err == nil {
			in.AuthCheck = prev.AuthCheck
			if prev.Parts.Bearer == id.Parts.Bearer {
				in.PrincipalKind, in.PrincipalKey = prev.PrincipalKind, prev.PrincipalKey
			}
		}
		if _, err := pg.UpsertIdentity(tid, in); err != nil {
			log.Printf("[program] task %d: identity %s: %v", tid, id.Name, err)
		}
	}
}

func (s *Server) pushProgramAccounts(cid int64) {
	ids, err := s.m.pg.ProgramTaskIDs(cid)
	if err != nil {
		return
	}
	for _, tid := range ids {
		s.pushProgramAccountsTo(cid, tid)
		if t, ok := s.m.Task(strconv.FormatInt(tid, 10)); ok {
			t.Notify()
		}
	}
}

// programPolicy is the program's own scope (in-scope assets minus excluded
// ones), used to keep only in-scope session material from a recording.
func (s *Server) programPolicy(cid int64) (*sandbox.EgressPolicy, error) {
	var domains, cidrs []string
	exact := companyScopeExact(s.m.pg, cid)
	rows, err := s.m.pg.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), raw FROM company_scope WHERE company_id=$1`, cid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var kind, dom, netStr, raw string
		if rows.Scan(&kind, &dom, &netStr, &raw) == nil {
			switch kind {
			case "domain":
				domains = append(domains, scopeDomainEntry(dom, raw, exact))
			case "ip", "cidr":
				cidrs = append(cidrs, netStr)
			}
		}
	}
	rows.Close()
	excl, err := s.m.pg.ScopeExclusions(cid)
	if err != nil {
		return nil, err
	}
	for _, e := range excl {
		domains = append(domains, "!"+e.Domain)
	}
	return sandbox.NewEgressPolicy("program-"+strconv.FormatInt(cid, 10), domains, cidrs, nil)
}

// --- required headers, read by the recording proxy at each request ---

type programHeaderCache struct {
	mu   sync.Mutex
	at   time.Time
	task map[string]programHeaderEntry
}

type programHeaderEntry struct {
	headers map[string]string // merged across the task's programs
	policy  *sandbox.EgressPolicy
}

func (s *Server) invalidateProgramHeaders() {
	s.progHeaders.mu.Lock()
	s.progHeaders.task = nil
	s.progHeaders.mu.Unlock()
}

// programHeadersFor returns the headers task's programs require on requests to
// host, nil when the host is outside the task's scope.
func (s *Server) programHeadersFor(taskID, host string) map[string]string {
	if s.m.pg == nil || taskID == "" {
		return nil
	}
	c := &s.progHeaders
	c.mu.Lock()
	if c.task == nil || time.Since(c.at) > 30*time.Second {
		c.task, c.at = map[string]programHeaderEntry{}, time.Now()
	}
	e, cached := c.task[taskID]
	c.mu.Unlock()
	if !cached {
		e.headers = map[string]string{}
		if t, ok := s.m.Task(taskID); ok {
			for _, cid := range t.lifecycleSnapshot().CompanyIDs {
				if rules, err := s.m.pg.ProgramRules(cid); err == nil {
					for k, v := range rules.Headers {
						e.headers[k] = v
					}
				}
			}
		}
		if len(e.headers) > 0 {
			info := taskSandboxRunInfo(s.m.pg, "", taskID)
			e.policy, _ = sandbox.NewEgressPolicy(taskID, info.ScopeDomains, info.ScopeCIDRs, nil)
		}
		c.mu.Lock()
		c.task[taskID] = e
		c.mu.Unlock()
	}
	if len(e.headers) == 0 || e.policy == nil || !e.policy.HostInScope(host) {
		return nil
	}
	return e.headers
}
