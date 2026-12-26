package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Authorization object-graph tools (gated by ARTEX_AUTHZ_GRAPH_ENABLED). Workers
// crystallize the app's authorization model into the durable per-company graph
// (db.AuthzStore): the owned objects, the endpoints that address them by id, the
// concrete id-exemplars each identity owns, and the outcome of each cross-identity
// test. The planner reads it back through graph_overview to dispatch concrete
// A-reaches-B's-object intents instead of re-deriving the model each run.

// authzNote tells the planner what the authz_graph block is and how to act on it.
const authzNote = "authz_graph is the persistent per-program authorization object-graph (durable across tasks). untested_cells are cross-identity test vectors the model implies but has not yet covered: actor acts on target's concrete object_ref via that endpoint. Dispatch the fireable ones (observed endpoint + ownership) as concrete BOLA/IDOR intents; a cell with outcome 'exposed' is broken authorization. It never reorders the frontier — treat it as a coverage map, not a claim gate."

// authzForTask resolves this task's program and returns the authz graph store for
// it. The graph is per-company, so a task with no (approved) company scope cannot
// use it.
func (t *ToolSet) authzForTask(ctx context.Context) (*db.AuthzStore, int64, error) {
	if t.dbh == nil {
		return nil, 0, fmt.Errorf("authorization object-graph is unavailable (no database handle in this context)")
	}
	if t.taskID <= 0 {
		return nil, 0, fmt.Errorf("authorization object-graph needs a task context")
	}
	ids, err := t.dbh.TaskCompanyIDsContext(ctx, t.taskID)
	if err != nil {
		return nil, 0, err
	}
	if len(ids) == 0 {
		return nil, 0, fmt.Errorf("this task has no approved program (company) scope; the authorization object-graph is per-program")
	}
	return t.dbh.Authz(), ids[0], nil
}

// authzOverview builds the graph_overview authz block: the per-program object
// model and the top untested cross-identity cells. Returns nil when the graph is
// unavailable or empty, so the overview stays byte-identical to before.
func (t *ToolSet) authzOverview(ctx context.Context) map[string]any {
	az, cid, err := t.authzForTask(ctx)
	if err != nil {
		return nil
	}
	sum, err := az.Summary(cid)
	if err != nil || sum.Objects == 0 {
		return nil
	}
	authz := map[string]any{"summary": sum}
	if objs, err := az.Objects(cid); err == nil && len(objs) > 0 {
		authz["objects"] = objs
	}
	if cells, err := az.UntestedCells(cid, 20); err == nil && len(cells) > 0 {
		authz["untested_cells"] = cells
	}
	return authz
}

// recordObject crystallizes one owned object into the per-program graph, with its
// id-addressing endpoints and the concrete id-exemplars each identity owns in the
// same call.
func (t *ToolSet) recordObject() actool.CoreTool {
	endpointItems := map[string]any{
		"type":        "array",
		"description": "optional: endpoints that read/mutate this object by id",
		"items": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"method":        map[string]any{"type": "string", "description": "HTTP method, e.g. GET"},
				"path_template": map[string]any{"type": "string", "description": "path with the id placeholder, e.g. /api/orders/{id}"},
				"operation":     map[string]any{"type": "string", "description": "read | write | delete | list | create (default read)"},
				"confidence":    map[string]any{"type": "string", "description": "observed (seen in traffic) or inferred; default inferred"},
				"note":          map[string]any{"type": "string"},
			},
			"required": []string{"path_template"},
		},
	}
	ownsItems := map[string]any{
		"type":        "array",
		"description": "optional: concrete id-exemplars an identity owns, so cross-identity tests become fireable",
		"items": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"identity":   map[string]any{"type": "string", "description": "the identity name (test account) that owns this instance"},
				"object_ref": map[string]any{"type": "string", "description": "the concrete id value, e.g. 10234 or a uuid"},
				"confidence": map[string]any{"type": "string", "description": "observed or inferred; default observed"},
				"note":       map[string]any{"type": "string"},
			},
			"required": []string{"identity", "object_ref"},
		},
	}
	return t.writeExpTool("record_object",
		"Record an owned object of the target app into the persistent authorization object-graph: a thing that belongs to someone and is addressed by an id (order, address, cart, loyalty account, message...). Give its type, the id field + id style, the endpoints that read/mutate it by id, and which identity owns which concrete id (owns). This is durable per-program memory the planner uses to generate systematic cross-identity (BOLA/IDOR) tests — record it whenever you learn how the app addresses an object, even if you are not testing authz right now.",
		obj(map[string]any{
			"object_type": str("the owned object type, e.g. 'order', 'address', 'cart', 'loyalty_account'"),
			"id_param":    str("optional: the request field carrying the object id, e.g. 'orderId'"),
			"id_style":    str("optional: numeric | uuid | slug | signed | composite | unknown"),
			"confidence":  str("'observed' (seen in real traffic) or 'inferred' (guessed from shape); default inferred"),
			"note":        str("optional: a short note about this object"),
			"endpoints":   endpointItems,
			"owns":        ownsItems,
		}, "object_type"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ObjectType string `json:"object_type"`
				IDParam    string `json:"id_param"`
				IDStyle    string `json:"id_style"`
				Confidence string `json:"confidence"`
				Note       string `json:"note"`
				Endpoints  []struct {
					Method       string `json:"method"`
					PathTemplate string `json:"path_template"`
					Operation    string `json:"operation"`
					Confidence   string `json:"confidence"`
					Note         string `json:"note"`
				} `json:"endpoints"`
				Owns []struct {
					Identity   string `json:"identity"`
					ObjectRef  string `json:"object_ref"`
					Confidence string `json:"confidence"`
					Note       string `json:"note"`
				} `json:"owns"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.ObjectType) == "" {
				return actool.Errorf("object_type must not be empty"), nil
			}
			az, cid, err := t.authzForTask(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			objID, err := az.UpsertObject(db.AuthzObject{
				CompanyID: cid, ObjectType: a.ObjectType, IDParam: a.IDParam,
				IDStyle: a.IDStyle, Note: a.Note, Confidence: a.Confidence, Source: "worker",
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var eps, owns int
			epErrs := map[string]string{}
			for _, e := range a.Endpoints {
				if strings.TrimSpace(e.PathTemplate) == "" {
					continue
				}
				if _, err := az.UpsertEndpoint(db.AuthzEndpoint{
					CompanyID: cid, ObjectID: objID, Method: e.Method, PathTemplate: e.PathTemplate,
					Operation: e.Operation, Confidence: e.Confidence, Note: e.Note, Source: "worker",
				}); err != nil {
					epErrs[e.Method+" "+e.PathTemplate] = err.Error()
					continue
				}
				eps++
			}
			for _, o := range a.Owns {
				if strings.TrimSpace(o.Identity) == "" || strings.TrimSpace(o.ObjectRef) == "" {
					continue
				}
				if _, err := az.RecordOwnership(db.AuthzOwnership{
					CompanyID: cid, ObjectID: objID, IdentityName: o.Identity, ObjectRef: o.ObjectRef,
					Confidence: o.Confidence, Note: o.Note, Source: "worker",
				}); err != nil {
					epErrs["own:"+o.Identity+":"+o.ObjectRef] = err.Error()
					continue
				}
				owns++
			}
			msg := fmt.Sprintf("object %q (#%d) recorded: %d endpoint(s), %d owner(s)", strings.ToLower(strings.TrimSpace(a.ObjectType)), objID, eps, owns)
			if len(epErrs) > 0 {
				b, _ := json.Marshal(epErrs)
				msg += " — some sub-items failed: " + string(b)
			}
			return actool.Text(msg), nil
		})
}

// opVerb renders an operation as the verb used in an intent summary.
func opVerb(op string) string {
	switch op {
	case "write", "create":
		return "modify"
	case "delete":
		return "delete"
	default:
		return "read"
	}
}

// authzIntentPriority ranks a cross-identity intent by the impact of its operation:
// a mutating test (write/delete) outranks a read. This is the authz-dispatch
// down-payment on impact-gating — higher-ceiling tests claim first.
func authzIntentPriority(op string) int {
	switch op {
	case "delete":
		return 8
	case "write", "create":
		return 7
	default:
		return 5
	}
}

// dispatchedAuthzEndpoints returns the endpoint ids that already have a live (not
// done/deleted) intent in this task, keyed by payload.authz_endpoint_id, so a
// repeated dispatch never floods the frontier with duplicate intents.
func (t *ToolSet) dispatchedAuthzEndpoints() map[int64]bool {
	out := map[int64]bool{}
	nodes, err := t.ts.ListByKind(db.KindIntent, 500)
	if err != nil {
		return out
	}
	for _, n := range nodes {
		if n.State == "done" || n.State == "deleted" {
			continue
		}
		var p struct {
			EP int64 `json:"authz_endpoint_id"`
		}
		if len(n.Payload) > 0 {
			_ = json.Unmarshal(n.Payload, &p)
		}
		if p.EP > 0 {
			out[p.EP] = true
		}
	}
	return out
}

// createAuthzIntent creates one cross-identity intent for an endpoint, bundling its
// untested (actor→target_ref) pairs, anchored to the endpoint asset when known and
// traced back to the origin fact.
func (t *ToolSet) createAuthzIntent(ep db.UntestedCell, pairs []db.UntestedCell) (int64, error) {
	const maxList = 6
	var sb strings.Builder
	fmt.Fprintf(&sb, "Cross-identity authorization test on %s %s (%s object): confirm an identity cannot %s another identity's %s by id. Untested pairs: ",
		ep.Method, ep.PathTemplate, ep.ObjectType, opVerb(ep.Operation), ep.ObjectType)
	for i, p := range pairs {
		if i >= maxList {
			fmt.Fprintf(&sb, " +%d more", len(pairs)-maxList)
			break
		}
		if i > 0 {
			sb.WriteString(", ")
		}
		fmt.Fprintf(&sb, "%s→%s", p.Actor, p.TargetRef)
	}
	sb.WriteString(". Replay as each actor against the victim's object_ref; record each with record_authz_test; report_finding if any actor reaches the victim's object.")
	var anchors []int64
	if ep.AssetID > 0 {
		anchors = []int64{ep.AssetID}
	}
	payload := map[string]any{"summary": sb.String(), "authz_endpoint_id": ep.EndpointID}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	id, err := t.ts.AddIntent(payload, authzIntentPriority(ep.Operation), anchors, t.worker)
	if err != nil {
		return 0, err
	}
	if origin, _ := t.ts.OriginFactID(); origin > 0 {
		_ = t.ts.Link(origin, db.RelDerivedFrom, id)
	}
	return id, nil
}

// dispatchAuthzTests turns the graph's fireable untested cross-identity cells into
// concrete intents — one per endpoint, bundling its pairs. Only fireable cells are
// dispatched; an endpoint already live in this task is skipped.
func (t *ToolSet) dispatchAuthzTests() actool.CoreTool {
	return t.writeExpTool("dispatch_authz_tests",
		"Turn the authz_graph's fireable untested cross-identity cells into concrete exploration intents — one intent per endpoint, bundling its untested (actor→target_ref) pairs — to systematically cover BOLA/IDOR on the program's object model. Each dispatched intent tells a worker to replay every actor against the victims' object ids and record each outcome with record_authz_test. Only fireable cells (observed endpoint + ownership) are dispatched; mutating endpoints (write/delete) get higher priority; an endpoint already dispatched in this task is skipped, so repeated calls never flood the frontier.",
		obj(map[string]any{
			"limit":        intp("max endpoints to dispatch as intents this call (default 8)"),
			"endpoint_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "optional: only these endpoint ids (from authz_graph.untested_cells); empty = every endpoint with fireable untested cells"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit       int               `json:"limit"`
				EndpointIDs []json.RawMessage `json:"endpoint_ids"`
			}
			_ = json.Unmarshal(in, &a)
			az, cid, err := t.authzForTask(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 8
			}
			want := map[int64]bool{}
			for _, raw := range a.EndpointIDs {
				if id := pid(raw); id > 0 {
					want[id] = true
				}
			}
			cells, err := az.UntestedCells(cid, 1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// Group fireable cells by endpoint, keeping first-seen order (the generator
			// already returns fireable rows first, ordered by object/path).
			order := []int64{}
			eps := map[int64]db.UntestedCell{}
			pairs := map[int64][]db.UntestedCell{}
			for _, c := range cells {
				if !c.Fireable {
					continue
				}
				if len(want) > 0 && !want[c.EndpointID] {
					continue
				}
				if _, ok := eps[c.EndpointID]; !ok {
					eps[c.EndpointID] = c
					order = append(order, c.EndpointID)
				}
				pairs[c.EndpointID] = append(pairs[c.EndpointID], c)
			}
			dispatched := t.dispatchedAuthzEndpoints()
			created := []int64{}
			skipped := 0
			for _, epID := range order {
				if len(created) >= limit {
					break
				}
				if dispatched[epID] {
					skipped++
					continue
				}
				id, err := t.createAuthzIntent(eps[epID], pairs[epID])
				if err != nil {
					continue
				}
				created = append(created, id)
			}
			out := map[string]any{"created_intents": created, "skipped_already_dispatched": skipped}
			if len(created) == 0 && skipped == 0 {
				out["note"] = "no fireable untested cells to dispatch — record more objects/ownership with record_object first (a cell is fireable only with an observed endpoint and observed ownership on both sides)"
			}
			return jsonResult(out)
		})
}

// recordAuthzTest records the outcome of one cross-identity test as a cell in the
// coverage ledger. The object and endpoint are upserted (observed) if not already
// present, so a test is never lost for want of a prior record_object.
func (t *ToolSet) recordAuthzTest() actool.CoreTool {
	return t.writeExpTool("record_authz_test",
		"Record the outcome of one cross-identity authorization test: actor (attacker identity) tried to act on target_ref (a victim's concrete object id) through this endpoint. outcome 'exposed' means authorization is broken (the actor reached the victim's object) — also report_finding for it; 'blocked' means it was properly denied. This fills the per-program coverage ledger so the same cell is not re-tested and the model's coverage is known. Prefer recording the object first with record_object, but this tool records the object/endpoint itself if missing.",
		obj(map[string]any{
			"object_type":     str("the object type the endpoint addresses, e.g. 'order'"),
			"method":          str("HTTP method, e.g. GET (default GET)"),
			"path_template":   str("the endpoint path template, e.g. /api/orders/{id}"),
			"operation":       str("optional: read | write | delete | list | create (default read)"),
			"actor":           str("the identity performing the request (the attacker)"),
			"target_ref":      str("the victim's concrete object id the actor targeted"),
			"target_identity": str("optional: the identity that owns target_ref (the victim)"),
			"outcome":         str("exposed (actor reached the victim's object → authz broken) | blocked (properly denied) | inconclusive | error"),
			"evidence":        str("optional: a seq/traffic pointer to the proof"),
			"finding_id":      idp("optional: the finding id if this produced a report"),
		}, "object_type", "path_template", "actor", "outcome"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ObjectType     string          `json:"object_type"`
				Method         string          `json:"method"`
				PathTemplate   string          `json:"path_template"`
				Operation      string          `json:"operation"`
				Actor          string          `json:"actor"`
				TargetRef      string          `json:"target_ref"`
				TargetIdentity string          `json:"target_identity"`
				Outcome        string          `json:"outcome"`
				Evidence       string          `json:"evidence"`
				FindingID      json.RawMessage `json:"finding_id"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.ObjectType) == "" || strings.TrimSpace(a.PathTemplate) == "" ||
				strings.TrimSpace(a.Actor) == "" {
				return actool.Errorf("object_type, path_template and actor are required"), nil
			}
			if !db.ValidCellOutcome(strings.TrimSpace(a.Outcome)) {
				return actool.Errorf("outcome must be one of exposed, blocked, inconclusive, error"), nil
			}
			az, cid, err := t.authzForTask(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// A test proves the object/endpoint exist → record them observed.
			objID, err := az.UpsertObject(db.AuthzObject{CompanyID: cid, ObjectType: a.ObjectType, Confidence: "observed", Source: "worker"})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			epID, err := az.UpsertEndpoint(db.AuthzEndpoint{
				CompanyID: cid, ObjectID: objID, Method: a.Method, PathTemplate: a.PathTemplate,
				Operation: a.Operation, Confidence: "observed", Source: "worker",
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := az.RecordCell(db.AuthzCell{
				CompanyID: cid, EndpointID: epID, ActorIdentity: a.Actor, TargetRef: a.TargetRef,
				TargetIdentity: a.TargetIdentity, Outcome: strings.TrimSpace(a.Outcome),
				TaskID: t.taskID, FindingID: pid(a.FindingID), Evidence: a.Evidence,
			}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("authz cell recorded: %s %s  %s→%s  = %s", a.Method, a.PathTemplate, a.Actor, a.TargetRef, strings.TrimSpace(a.Outcome))), nil
		})
}
