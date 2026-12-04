package server

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/apiop"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

// The operation index turns recorded traffic into endpoint-operation assets:
// every in-scope request a task's workers or a program's recording sent to a
// GraphQL, JSON-RPC, SOAP or parameter-dispatched endpoint becomes one
// endpoint asset per operation (url, method, operation), with who sent it and
// what they got (RecordEndpointSeen). It reads the traffic store behind a
// persistent cursor, so the traffic recorded before it existed is indexed too.

const (
	opFeedName  = "endpoint-operations/v4" // v4: no API-less probes, no GraphQL validation failures
	opFeedBatch = 500
	opFeedEvery = 5 * time.Second
)

// Actor labels for requests sent without an injected identity.
const (
	actorAnonymous  = "anonymous"  // no Cookie and no Authorization header
	actorUnlabelled = "unlabelled" // carried its own session material
)

// opScope is what an exchange owner ("<task>" or "program:<n>") resolves to.
type opScope struct {
	owner     string // "task:<n>" / "program:<n>"
	taskID    int64
	companyID int64
	pol       *sandbox.EgressPolicy
}

// opIndexer keeps the dispatcher parameters seen once: a parameter is only a
// dispatcher once the same endpoint is called with two different values.
type opIndexer struct {
	mu      sync.Mutex
	pending map[string]pendingParam // url|method|param -> first sighting
}

type pendingParam struct {
	op    apiop.Op
	actor string
	scope *opScope
	x     traffic.FeedExchange
}

func (s *Server) runOperationIndex(ctx context.Context) {
	tr := s.m.Traffic()
	if tr == nil || s.m.pg == nil {
		return
	}
	ix := &opIndexer{pending: map[string]pendingParam{}}
	t := time.NewTicker(opFeedEvery)
	defer t.Stop()
	for {
		for {
			n, err := s.indexOperations(tr, ix)
			if err != nil {
				slog.Warn("[op-index] batch failed", "err", err)
				break
			}
			if n < opFeedBatch {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// indexOperations handles one batch after the cursor and returns its size.
func (s *Server) indexOperations(tr *traffic.Traffic, ix *opIndexer) (int, error) {
	cur, err := tr.FeedCursor(opFeedName)
	if err != nil {
		return 0, err
	}
	xs, err := tr.ExchangesAfter(cur, opFeedBatch)
	if err != nil || len(xs) == 0 {
		return 0, err
	}
	scopes := map[string]*opScope{}
	for _, x := range xs {
		s.indexExchangeOps(x, scopes, ix)
	}
	return len(xs), tr.SetFeedCursor(opFeedName, xs[len(xs)-1].Rowid)
}

func (s *Server) indexExchangeOps(x traffic.FeedExchange, scopes map[string]*opScope, ix *opIndexer) {
	if x.Task == "" || strings.Contains(strings.ToLower(x.RespHead), "\nx-bountex-control:") {
		return // unattributed, or the proxy's own answer (never reached the target)
	}
	u, err := url.Parse(x.URL)
	if err != nil || u.Host == "" {
		return
	}
	hdr := headFields(x.ReqHead)
	ops := apiop.Extract(x.Method, u, hdr, x.ReqBody)
	if len(ops) == 0 {
		return
	}
	sc, ok := scopes[x.Task]
	if !ok {
		sc = s.opScopeFor(x.Task)
		scopes[x.Task] = sc
	}
	if sc == nil || sc.pol == nil || !sc.pol.HostInScope(u.Hostname()) {
		return
	}
	actor := x.Actor
	if actor == "" {
		actor = actorAnonymous
		if hdr.Get("Cookie") != "" || hdr.Get("Authorization") != "" {
			actor = actorUnlabelled
		}
	}
	speaks := speaksJSONAPI(x.Status, headFields(x.RespHead).Get("Content-Type"))
	for _, op := range ops {
		if (op.Kind == apiop.KindGraphQL || op.Kind == apiop.KindJSONRPC) && !speaks {
			continue // a probe to a path that is not an API (scanner wordlists)
		}
		if op.Kind == apiop.KindGraphQL && x.Status == 400 {
			// GraphQL answers 400 to a document that does not validate against
			// the schema ("Cannot query field"): a guessed field, not an
			// operation of the target. 401/403 still count: it exists.
			continue
		}
		if op.Candidate {
			s.indexParamOp(op, actor, sc, x, ix)
			continue
		}
		s.saveOp(op, actor, sc, x)
	}
}

// speaksJSONAPI reports whether a response comes from an endpoint that
// answers GraphQL/JSON-RPC: JSON content (an error object counts, a 401 with
// a GraphQL error is still the API) and not "no such route". Scanners post
// introspection queries to dozens of guessed paths (/graphiql.js, /altair…)
// that answer 404 or an HTML page; those are not operations of the target.
func speaksJSONAPI(status int, contentType string) bool {
	switch status {
	case 0, 404, 405, 501:
		return false
	}
	return strings.Contains(strings.ToLower(contentType), "json")
}

// indexParamOp records a dispatcher candidate once a second value shows up
// on the same endpoint (or right away when the endpoint already has one).
func (s *Server) indexParamOp(op apiop.Op, actor string, sc *opScope, x traffic.FeedExchange, ix *opIndexer) {
	base := opURL(x.URL)
	if n, err := s.assetStore().EndpointOperationValues(base, x.Method, op.Param); err == nil && n > 0 {
		s.saveOp(op, actor, sc, x)
		return
	}
	key := base + "|" + strings.ToUpper(x.Method) + "|" + op.Param
	ix.mu.Lock()
	first, seen := ix.pending[key]
	if !seen {
		if len(ix.pending) > 10000 {
			ix.pending = map[string]pendingParam{}
		}
		ix.pending[key] = pendingParam{op: op, actor: actor, scope: sc, x: x}
	}
	ix.mu.Unlock()
	if !seen || first.op.Name == op.Name {
		return
	}
	ix.mu.Lock()
	delete(ix.pending, key)
	ix.mu.Unlock()
	s.saveOp(first.op, first.actor, first.scope, first.x)
	s.saveOp(op, actor, sc, x)
}

func (s *Server) saveOp(op apiop.Op, actor string, sc *opScope, x traffic.FeedExchange) {
	as := s.assetStore()
	if as == nil {
		return
	}
	id, err := as.UpsertEndpoint(db.UpsertEndpointReq{
		URL: opURL(x.URL), Method: x.Method, Operation: op.Name, Params: op.Params,
		TaskID: sc.taskID, CompanyID: sc.companyID,
	})
	if err != nil {
		slog.Warn("[op-index] upsert failed", "op", op.Name, "err", err)
		return
	}
	ts := time.Now().Unix()
	if p := strings.IndexByte(x.ID, '-'); p > 0 {
		if v, err := strconv.ParseInt(x.ID[:p], 10, 64); err == nil {
			ts = v
		}
	}
	if err := as.RecordEndpointSeen(id, sc.owner, actor, x.Status, ts); err != nil {
		slog.Warn("[op-index] record seen failed", "op", op.Name, "err", err)
	}
}

// opScopeFor resolves an exchanges.task_id to its owner and scope; nil when
// the task or program no longer exists.
func (s *Server) opScopeFor(owner string) *opScope {
	if strings.HasPrefix(owner, "program:") {
		cid, err := strconv.ParseInt(strings.TrimPrefix(owner, "program:"), 10, 64)
		if err != nil {
			return nil
		}
		pol, err := s.programPolicy(cid)
		if err != nil {
			return nil
		}
		return &opScope{owner: owner, companyID: cid, pol: pol}
	}
	tid, err := strconv.ParseInt(owner, 10, 64)
	if err != nil {
		return nil
	}
	info := taskSandboxRunInfo(s.m.pg, "", owner)
	pol, err := sandbox.NewEgressPolicy(owner, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		return nil
	}
	sc := &opScope{owner: "task:" + owner, taskID: tid, pol: pol}
	if t, ok := s.m.Task(owner); ok {
		if ids := t.lifecycleSnapshot().CompanyIDs; len(ids) > 0 {
			sc.companyID = ids[0]
		}
	}
	return sc
}

// opURL is the endpoint URL of an operation: the query string selects the
// operation (or carries its arguments), so it is not part of the endpoint.
func opURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.RawQuery, u.Fragment, u.ForceQuery = "", "", false
	return u.String()
}

// headFields parses the header lines of a recorded request head (its first
// line is the request line).
func headFields(head string) http.Header {
	h := http.Header{}
	lines := strings.Split(head, "\n")
	for _, l := range lines[min(1, len(lines)):] {
		l = strings.TrimRight(l, "\r")
		name, val, ok := strings.Cut(l, ":")
		if !ok || strings.TrimSpace(name) == "" {
			continue
		}
		h.Add(strings.TrimSpace(name), strings.TrimSpace(val))
	}
	return h
}
