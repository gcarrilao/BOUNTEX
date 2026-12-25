package server

// mcp_tools.go — the tools BOUNTEX exposes over MCP (see mcp.go). Each tool is
// a thin mapping onto existing /api routes; list outputs are projected to the
// fields an operator needs so results stay small.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const operatorQuestionPrefix = "OPERATOR INPUT REQUESTED:"

func (s *Server) mcpTools() []mcpTool {
	strArr := func(desc string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
	}
	scopeItems := map[string]any{
		"type": "array",
		"description": "scope entries to add (and approve) on the task: kind root_domain|subdomain|ip|cidr|company|keyword, value " +
			"e.g. {kind:root_domain,value:target.com} or {kind:cidr,value:172.21.0.2/32} (a lab target on a private IP needs its CIDR)",
		"items": mcpObj(map[string]any{"kind": sProp("string", "scope kind"), "value": sProp("string", "scope value")}, "kind", "value"),
	}
	taskID := sProp("string", "task id")
	intentID := sProp("string", "intent id")

	return []mcpTool{
		{
			Name:        "tasks_list",
			Description: "List tasks with status, goal progress, findings by severity, in-flight intents and target_gate.",
			Schema:      mcpObj(map[string]any{}),
			Call: func(ctx context.Context, api mcpAPI, _ map[string]any) (any, error) {
				out, err := mcpCall(ctx, api, http.MethodGet, "/api/tasks", nil, nil)
				if err != nil {
					return nil, err
				}
				var rows []map[string]any
				for _, t := range asSlice(asMap(out)["tasks"]) {
					rows = append(rows, pick(asMap(t), "id", "name", "status", "paused", "queued", "goals_met", "goals_total", "in_flight", "findings", "target_gate", "post_exploitation", "mode", "last_activity_unix"))
				}
				return map[string]any{"tasks": rows}, nil
			},
		},
		{
			Name:        "task_get",
			Description: "Get one task: status, description, goal, settings, progress, its goals and its scope.",
			Schema:      mcpObj(map[string]any{"task_id": taskID}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				task, err := mcpCall(ctx, api, http.MethodGet, "/api/tasks/"+id, nil, nil)
				if err != nil {
					return nil, err
				}
				out := map[string]any{"task": task}
				if g, err := mcpCall(ctx, api, http.MethodGet, "/api/tasks/"+id+"/goals", nil, nil); err == nil {
					out["goals"] = asMap(g)["goals"]
				}
				if sc, err := mcpCall(ctx, api, http.MethodGet, "/api/tasks/"+id+"/scope", nil, nil); err == nil {
					out["scope"] = projectScope(asSlice(asMap(sc)["scope"]))
				}
				return out, nil
			},
		},
		{
			Name: "task_create",
			Description: "Create a task and start it. Scope entries are added and approved right after creation (worker egress " +
				"only reaches approved scope). Credentials are test accounts the agents log in with.",
			Schema: mcpObj(map[string]any{
				"name":        sProp("string", "short task name"),
				"description": sProp("string", "target and background (what the target is, accounts' roles, what to ignore)"),
				"goal":        sProp("string", "what to achieve"),
				"scope":       scopeItems,
				"credentials": map[string]any{
					"type":        "array",
					"description": "test accounts",
					"items": mcpObj(map[string]any{
						"domain": sProp("string", "site the account belongs to, e.g. target.com"), "username": sProp("string", "email or username"),
						"password": sProp("string", "password (empty = the agent registers the account)"), "note": sProp("string", "role, e.g. victim / attacker"),
					}, "domain", "username"),
				},
				"company_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "companies to link (their scope applies)"},
				"target_gate":       sProp("boolean", "ask the operator before each new host:port (default on for scoped tasks)"),
				"post_exploitation": sProp("boolean", "allow escalating confirmed vulns (SQLi→RCE, bulk extraction, pivoting). Default false: prove and stop"),
				"mode":              sProp("string", "chat-autonomy dial: 'manual' (default) = talking to the task never resumes a paused/completed scan (it can still dispatch a bounded one-off worker); 'semi_automatic' = a chat turn revives the task into autonomous planning"),
			}, "description", "goal"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				body := map[string]any{"name": argStr(args, "name"), "description": argStr(args, "description"), "goal": argStr(args, "goal")}
				if v, ok := args["credentials"]; ok {
					body["credentials"] = v
				}
				if v, ok := args["company_ids"]; ok {
					body["company_ids"] = v
				}
				for _, k := range []string{"target_gate", "post_exploitation"} {
					if v, ok := argBool(args, k); ok {
						body[k] = v
					}
				}
				if v := argStr(args, "mode"); v != "" {
					body["mode"] = v
				}
				created, err := mcpCall(ctx, api, http.MethodPost, "/api/tasks", nil, body)
				if err != nil {
					return nil, err
				}
				id := fmt.Sprint(asMap(created)["id"])
				out := map[string]any{"task": pick(asMap(created), "id", "name", "status", "target_gate", "post_exploitation", "mode")}
				var scopeResults []map[string]any
				for _, e := range asSlice(args["scope"]) {
					em := asMap(e)
					r := map[string]any{"kind": em["kind"], "value": em["value"]}
					if _, err := mcpCall(ctx, api, http.MethodPost, "/api/tasks/"+id+"/scope", nil,
						map[string]any{"kind": em["kind"], "value": em["value"], "reason": "added with the task via MCP"}); err != nil {
						r["error"] = err.Error()
					} else {
						r["ok"] = true
					}
					scopeResults = append(scopeResults, r)
				}
				if scopeResults != nil {
					out["scope"] = scopeResults
				}
				return out, nil
			},
		},
		{
			Name:        "task_control",
			Description: "Pause or resume a task (resume re-admits it and wakes the planner).",
			Schema: mcpObj(map[string]any{"task_id": taskID,
				"action": map[string]any{"type": "string", "enum": []string{"pause", "resume", "resume_planning"}}}, "task_id", "action"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				return mcpCall(ctx, api, http.MethodPost, "/api/tasks/"+id+"/control", nil, map[string]any{"action": argStr(args, "action")})
			},
		},
		{
			Name:        "task_update",
			Description: "Change a running task's settings: target_gate (per host:port approvals), post_exploitation (allow escalation beyond proof; default off), mode (manual|semi_automatic chat dial), plan_quiet_mode, name, pinned.",
			Schema: mcpObj(map[string]any{"task_id": taskID, "target_gate": sProp("boolean", "approval gate for new targets"),
				"plan_quiet_mode":   sProp("boolean", "suppress redundant planning rounds"),
				"post_exploitation": sProp("boolean", "allow escalating confirmed vulns beyond proof"), "name": sProp("string", "new name"),
				"mode":   sProp("string", "chat-autonomy dial: 'manual' = talking never resumes a paused/completed scan; 'semi_automatic' = a chat turn revives it"),
				"pinned": sProp("boolean", "pin in the task list")}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				body := map[string]any{}
				for _, k := range []string{"target_gate", "post_exploitation", "plan_quiet_mode", "pinned"} {
					if v, ok := argBool(args, k); ok {
						body[k] = v
					}
				}
				if v := argStr(args, "name"); v != "" {
					body["name"] = v
				}
				if v := argStr(args, "mode"); v != "" {
					body["mode"] = v
				}
				if len(body) == 0 {
					return nil, mcpErrf("nothing to update")
				}
				out, err := mcpCall(ctx, api, http.MethodPatch, "/api/tasks/"+id, nil, body)
				if err != nil {
					return nil, err
				}
				return pick(asMap(out), "id", "name", "status", "target_gate", "post_exploitation", "mode", "plan_quiet_mode", "pinned"), nil
			},
		},
		{
			Name:        "scope_list",
			Description: "List a task's scope entries (source: manual = operator-approved, agent/auto = proposed).",
			Schema:      mcpObj(map[string]any{"task_id": taskID}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				out, err := mcpCall(ctx, api, http.MethodGet, "/api/tasks/"+id+"/scope", nil, nil)
				if err != nil {
					return nil, err
				}
				return map[string]any{"scope": projectScope(asSlice(asMap(out)["scope"]))}, nil
			},
		},
		{
			Name: "scope_add",
			Description: "Add and approve a scope entry on a task (also approves a matching agent-proposed entry). " +
				"Worker egress reaches only approved scope; a target on a private IP also needs its ip/cidr entry.",
			Schema: mcpObj(map[string]any{"task_id": taskID,
				"kind":   map[string]any{"type": "string", "enum": []string{"root_domain", "subdomain", "ip", "cidr", "company", "icp", "keyword"}},
				"value":  sProp("string", "domain, IP, CIDR, company id/name…"),
				"reason": sProp("string", "why (kept on the entry)")}, "task_id", "kind", "value"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				return mcpCall(ctx, api, http.MethodPost, "/api/tasks/"+id+"/scope", nil,
					map[string]any{"kind": argStr(args, "kind"), "value": argStr(args, "value"), "reason": argStr(args, "reason")})
			},
		},
		{
			Name:        "scope_delete",
			Description: "Remove a scope entry from a task.",
			Schema:      mcpObj(map[string]any{"task_id": taskID, "scope_id": sProp("string", "scope entry id (scope_list)")}, "task_id", "scope_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				sid, err := argID(args, "scope_id")
				if err != nil {
					return nil, err
				}
				return mcpCall(ctx, api, http.MethodDelete, "/api/tasks/"+id+"/scope/"+sid, nil, nil)
			},
		},
		{
			Name:        "intents_list",
			Description: "List a task's intents (units of work) with state and summary. Filter by state (csv: open,running,paused,blocked,exhausted,stopped,done) or text.",
			Schema: mcpObj(map[string]any{"task_id": taskID, "state": sProp("string", "csv of states"),
				"q": sProp("string", "text filter"), "limit": sProp("integer", "max items (default 50)")}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				return s.mcpIntents(ctx, api, id, argStr(args, "state"), argStr(args, "q"), argStr(args, "limit"))
			},
		},
		{
			Name: "intent_control",
			Description: "Pause, resume (paused → open, re-queued without a message) or cancel one intent. " +
				"To answer an operator question use operator_answer instead.",
			Schema: mcpObj(map[string]any{"task_id": taskID, "intent_id": intentID,
				"action": map[string]any{"type": "string", "enum": []string{"pause", "resume", "cancel"}},
				"reason": sProp("string", "required for cancel"),
				"mode":   map[string]any{"type": "string", "enum": []string{"soft", "hard"}, "description": "cancel mode (hard also deletes its facts/findings)"}},
				"task_id", "intent_id", "action"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				iid, err := argID(args, "intent_id")
				if err != nil {
					return nil, err
				}
				body := map[string]any{"action": argStr(args, "action"), "reason": argStr(args, "reason")}
				if m := argStr(args, "mode"); m != "" {
					body["mode"] = m
				}
				return mcpCall(ctx, api, http.MethodPost, "/api/tasks/"+id+"/intents/"+iid+"/control", nil, body)
			},
		},
		{
			Name: "intents_resume_paused",
			Description: "Resume every paused intent of a task at once. With message, each paused intent gets it as the operator's reply " +
				"(the right way to clear a batch of identical operator questions, e.g. after fixing scope); without, they are re-queued.",
			Schema: mcpObj(map[string]any{"task_id": taskID, "message": sProp("string", "optional operator reply sent to each")}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				list, err := s.mcpIntents(ctx, api, id, "paused", "", "500")
				if err != nil {
					return nil, err
				}
				msg := argStr(args, "message")
				var results []map[string]any
				for _, it := range asSlice(asMap(list)["intents"]) {
					iid := fmt.Sprint(asMap(it)["id"])
					r := map[string]any{"intent_id": iid}
					var cerr error
					if msg != "" {
						_, cerr = mcpCall(ctx, api, http.MethodPost, "/api/tasks/"+id+"/intents/"+iid+"/messages", nil,
							map[string]any{"message": msg, "request_id": mcpRequestID()})
					} else {
						_, cerr = mcpCall(ctx, api, http.MethodPost, "/api/tasks/"+id+"/intents/"+iid+"/control", nil,
							map[string]any{"action": "resume", "reason": "resumed via MCP"})
					}
					if cerr != nil {
						r["error"] = cerr.Error()
					} else {
						r["ok"] = true
					}
					results = append(results, r)
				}
				return map[string]any{"resumed": results, "count": len(results)}, nil
			},
		},
		{
			Name:        "intent_rerun",
			Description: "Rerun a blocked/exhausted/stopped intent from scratch (facts and findings kept). Without intent_id, reruns all blocked intents.",
			Schema:      mcpObj(map[string]any{"task_id": taskID, "intent_id": intentID}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				if iid := argStr(args, "intent_id"); iid != "" {
					return mcpCall(ctx, api, http.MethodPost, "/api/tasks/"+id+"/intents/"+url.PathEscape(iid)+"/rerun", nil, nil)
				}
				return mcpCall(ctx, api, http.MethodPost, "/api/tasks/"+id+"/intents/rerun-blocked", nil, nil)
			},
		},
		{
			Name:        "operator_questions",
			Description: "List the questions agents asked the operator (paused intents waiting for a reply), with the question text.",
			Schema:      mcpObj(map[string]any{"task_id": taskID}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				list, err := s.mcpIntents(ctx, api, id, "paused", "", "500")
				if err != nil {
					return nil, err
				}
				var qs []map[string]any
				for _, it := range asSlice(asMap(list)["intents"]) {
					im := asMap(it)
					iid := fmt.Sprint(im["id"])
					q := map[string]any{"intent_id": iid, "intent": im["summary"]}
					hist, herr := mcpCall(ctx, api, http.MethodGet, "/api/exploration/activity/history",
						url.Values{"task": {id}, "session": {"intent:" + iid}, "limit": {"60"}}, nil)
					if herr == nil {
						if text, worker, ok := latestOperatorQuestion(asSlice(asMap(hist)["items"])); ok {
							q["question"], q["worker"] = text, worker
						}
					}
					if _, asked := q["question"]; !asked {
						q["note"] = "paused without an operator question (paused by hand or by the engine); intent_control resume re-queues it"
					}
					qs = append(qs, q)
				}
				return map[string]any{"questions": qs, "count": len(qs)}, nil
			},
		},
		{
			Name:        "operator_answer",
			Description: "Answer an agent's operator question: the paused intent resumes with your message as its next turn. The task must not be paused.",
			Schema:      mcpObj(map[string]any{"task_id": taskID, "intent_id": intentID, "message": sProp("string", "your reply (≤4000 chars)")}, "task_id", "intent_id", "message"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				iid, err := argID(args, "intent_id")
				if err != nil {
					return nil, err
				}
				return mcpCall(ctx, api, http.MethodPost, "/api/tasks/"+id+"/intents/"+iid+"/messages", nil,
					map[string]any{"message": argStr(args, "message"), "request_id": mcpRequestID()})
			},
		},
		{
			Name: "task_message",
			Description: "Send a message to a task's main agent (the orchestrator), like the task chat in the console: " +
				"steer the planning, point out what to (re)verify, add context. Returns at once; the reply streams " +
				"into the task's activity (see activity_tail session main).",
			Schema: mcpObj(map[string]any{"task_id": taskID, "message": sProp("string", "the message")}, "task_id", "message"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				msg := argStr(args, "message")
				if msg == "" {
					return nil, mcpErrf("missing required argument %q", "message")
				}
				return mcpCall(ctx, api, http.MethodPost, "/api/chat", url.Values{"task": {id}}, map[string]any{"message": msg})
			},
		},
		{
			Name: "approvals_list",
			Description: "List approval requests (target gate pins per host:port, command approvals). Default: pending ones, " +
				"optionally for one task; pass status to see decided ones of a task.",
			Schema: mcpObj(map[string]any{"task_id": sProp("string", "limit to a task"),
				"status": map[string]any{"type": "string", "enum": []string{"pending", "allowed", "denied", "timeout"}}}),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				tid, status := argStr(args, "task_id"), argStr(args, "status")
				var rows []any
				if status == "" || status == "pending" {
					out, err := mcpCall(ctx, api, http.MethodGet, "/api/intercept/pending", nil, nil)
					if err != nil {
						return nil, err
					}
					for _, p := range asSlice(asMap(out)["pending"]) {
						if tid == "" || fmt.Sprint(asMap(p)["task_id"]) == tid {
							rows = append(rows, projectApproval(asMap(p)))
						}
					}
				} else {
					if tid == "" {
						return nil, mcpErrf("task_id is required to list %s approvals", status)
					}
					out, err := mcpCall(ctx, api, http.MethodGet, "/api/intercept/task/"+url.PathEscape(tid), url.Values{"status": {status}, "size": {"100"}}, nil)
					if err != nil {
						return nil, err
					}
					for _, p := range asSlice(asMap(out)["items"]) {
						rows = append(rows, projectApproval(asMap(p)))
					}
				}
				return map[string]any{"approvals": rows, "count": len(rows)}, nil
			},
		},
		{
			Name:        "approval_decide",
			Description: "Allow or deny one or more pending approval requests. Allowing a target pin does not widen worker egress; that needs scope_add.",
			Schema: mcpObj(map[string]any{"ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "approval ids"},
				"decision": map[string]any{"type": "string", "enum": []string{"allowed", "denied"}}}, "ids", "decision"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				ids := asSlice(args["ids"])
				if len(ids) == 0 {
					return nil, mcpErrf("ids is empty")
				}
				return mcpCall(ctx, api, http.MethodPost, "/api/intercept/pending/batch-decide", nil,
					map[string]any{"ids": ids, "decision": argStr(args, "decision")})
			},
		},
		{
			Name:        "findings_list",
			Description: "List a task's findings: severity, class, name, status, verification and traffic evidence count.",
			Schema:      mcpObj(map[string]any{"task_id": taskID}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				out, err := mcpCall(ctx, api, http.MethodGet, "/api/exploration/findings", url.Values{"task": {id}}, nil)
				if err != nil {
					return nil, err
				}
				var rows []map[string]any
				for _, f := range asSlice(out) {
					row := pick(asMap(f), "finding_id", "id", "severity", "vulnclass", "name", "status",
						"verification_status", "poe_level", "traffic_count", "intent_id", "inherited")
					if sum := fmt.Sprint(nz(asMap(f)["summary"])); sum != "" {
						row["summary"] = clipStr(sum, 220)
					}
					rows = append(rows, row)
				}
				return map[string]any{"findings": rows, "count": len(rows)}, nil
			},
		},
		{
			Name:        "finding_get",
			Description: "Get one finding in full (summary, evidence, report, verification) with its bound traffic evidence (baseline/proof exchanges).",
			Schema:      mcpObj(map[string]any{"finding_id": sProp("string", "finding_id from findings_list")}, "finding_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				fid, err := argID(args, "finding_id")
				if err != nil {
					return nil, err
				}
				f, err := mcpCall(ctx, api, http.MethodGet, "/api/exploration/findings/"+fid, nil, nil)
				if err != nil {
					return nil, err
				}
				out := map[string]any{"finding": f}
				if tr, err := mcpCall(ctx, api, http.MethodGet, "/api/exploration/findings/"+fid+"/traffic", nil, nil); err == nil {
					out["traffic"] = asMap(tr)["bindings"]
				}
				return out, nil
			},
		},
		{
			Name: "activity_tail",
			Description: "Recent activity of one session of a task: an intent's worker trace (intent_id), or the planner (session=plan). " +
				"Each item: kind (thinking/tool_use/tool_result/user/result), tool, summary.",
			Schema: mcpObj(map[string]any{"task_id": taskID, "intent_id": intentID,
				"session": sProp("string", "plan | main (used when intent_id is empty; default plan)"),
				"limit":   sProp("integer", "items (default 40, max 200)")}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				session := argStr(args, "session")
				if iid := argStr(args, "intent_id"); iid != "" {
					session = "intent:" + iid
				}
				if session == "" {
					session = "plan"
				}
				limit := argStr(args, "limit")
				if limit == "" {
					limit = "40"
				}
				out, err := mcpCall(ctx, api, http.MethodGet, "/api/exploration/activity/history",
					url.Values{"task": {id}, "session": {session}, "limit": {limit}}, nil)
				if err != nil {
					return nil, err
				}
				var rows []map[string]any
				for _, a := range asSlice(asMap(out)["items"]) {
					am := asMap(a)
					row := pick(am, "seq", "ts", "worker", "kind", "tool", "is_error")
					row["summary"] = clipStr(fmt.Sprint(am["summary"]), 400)
					rows = append(rows, row)
				}
				return map[string]any{"session": session, "items": rows, "has_more": asMap(out)["has_more"]}, nil
			},
		},
		{
			Name:        "traffic_search",
			Description: "Search captured HTTP traffic. Filters: task_id (exchanges sent by that task's sandboxed workers; program:<id> = what the operator recorded for that program with the extension), host, path (template substring), method, status (404 or 4xx), q (text), body (full-text in bodies).",
			Schema: mcpObj(map[string]any{"task_id": sProp("string", "only this task's worker traffic, or program:<id> for a program's recorded traffic"), "host": sProp("string", "host substring"), "path": sProp("string", "path substring"),
				"method": sProp("string", "HTTP method"), "status": sProp("string", "e.g. 200 or 4xx"), "q": sProp("string", "text"),
				"body": sProp("string", "full-text in bodies"), "page": sProp("integer", "0-based page"), "size": sProp("integer", "page size (default 50)")}),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				q := passQuery(args, "host", "path", "method", "status", "q", "body", "page", "size")
				if tid := argStr(args, "task_id"); tid != "" {
					q.Set("task", tid)
				}
				if q.Get("size") == "" {
					q.Set("size", "50")
				}
				out, err := mcpCall(ctx, api, http.MethodGet, "/api/traffic", q, nil)
				if err != nil {
					return nil, err
				}
				m := asMap(out)
				return map[string]any{"total": m["total"], "page": m["page"], "exchanges": m["exchanges"]}, nil
			},
		},
		{
			Name:        "traffic_get",
			Description: "Get one captured exchange (raw request and response, clipped).",
			Schema:      mcpObj(map[string]any{"id": sProp("string", "exchange id")}, "id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "id")
				if err != nil {
					return nil, err
				}
				out, err := mcpCall(ctx, api, http.MethodGet, "/api/traffic/exchange", url.Values{"id": {id}}, nil)
				if err != nil {
					return nil, err
				}
				m := asMap(out)
				return map[string]any{"id": m["id"], "ts": m["ts"], "request": clipStr(fmt.Sprint(m["req"]), 20000), "response": clipStr(fmt.Sprint(m["resp"]), 40000)}, nil
			},
		},
		{
			Name:        "company_create",
			Description: "Create a company (a program / engagement) with its in-scope assets. Then configure it with program_update (out of scope, rules, headers) and program_account_add, and launch tasks from it with program_task_create.",
			Schema:      mcpObj(map[string]any{"name": sProp("string", "company / program name"), "scope": strArr("scope entries, e.g. target.com, *.target.com, 172.21.0.2/32")}, "name"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				body := map[string]any{"name": argStr(args, "name")}
				if v, ok := args["scope"]; ok {
					body["scope"] = v
				}
				return mcpCall(ctx, api, http.MethodPost, "/api/companies", nil, body)
			},
		},
		{
			Name:        "program_get",
			Description: "Read a program (a company): in-scope and out-of-scope assets, rules (out-of-scope vulnerability classes, program rules, required headers, notes), test accounts with the state of their recorded sessions, and its live tasks.",
			Schema:      mcpObj(map[string]any{"id": sProp("integer", "program (company) id")}, "id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "id")
				if err != nil {
					return nil, err
				}
				return mcpCall(ctx, api, http.MethodGet, "/api/programs/"+url.PathEscape(id), nil, nil)
			},
		},
		{
			Name: "program_update",
			Description: "Configure a program so every task launched from it inherits it. out_of_scope adds excluded assets (hosts; the egress blocks them, the most specific scope entry wins). " +
				"oos_vulns / rules / headers / notes REPLACE the current values when given (read program_get first and send the full list): oos_vulns are vulnerability classes the program does not accept, rules are program rules, headers are added by the recording proxy to every in-scope request (e.g. X-HackerOne-Research: <user>), notes are context for the agents. Live tasks of the program get the new rules.",
			Schema: mcpObj(map[string]any{
				"id":           sProp("integer", "program (company) id"),
				"out_of_scope": strArr("out-of-scope assets to add, e.g. info.target.com, *.legacy.target.com"),
				"oos_vulns":    strArr("vulnerability classes the program does not accept"),
				"rules":        strArr("program rules, e.g. do not complete payments; max 5 req/s"),
				"headers":      map[string]any{"type": "object", "description": "header name -> value required on every request", "additionalProperties": map[string]any{"type": "string"}},
				"notes":        sProp("string", "context for the agents: what the app is, roles, how to sign up"),
			}, "id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "id")
				if err != nil {
					return nil, err
				}
				base := "/api/programs/" + url.PathEscape(id)
				out := map[string]any{}
				if v, ok := args["out_of_scope"]; ok {
					res, err := mcpCall(ctx, api, http.MethodPost, base+"/exclusions", nil, map[string]any{"entries": v})
					if err != nil {
						return nil, err
					}
					out["out_of_scope"] = res
				}
				_, hasV := args["oos_vulns"]
				_, hasR := args["rules"]
				_, hasH := args["headers"]
				_, hasN := args["notes"]
				if hasV || hasR || hasH || hasN {
					cur := asMap(nil)
					if got, err := mcpCall(ctx, api, http.MethodGet, base, nil, nil); err == nil {
						cur = asMap(asMap(got)["rules"])
					}
					rules := map[string]any{"oos_vulns": cur["oos_vulns"], "rules": cur["rules"], "headers": cur["headers"], "notes": cur["notes"]}
					for _, k := range []string{"oos_vulns", "rules", "headers", "notes"} {
						if v, ok := args[k]; ok {
							rules[k] = v
						}
					}
					res, err := mcpCall(ctx, api, http.MethodPut, base+"/rules", nil, rules)
					if err != nil {
						return nil, err
					}
					out["rules"] = res
				}
				return out, nil
			},
		},
		{
			Name:        "program_account_add",
			Description: "Add (or update) a program test account; every live and future task of the program gets it. An empty password means the agents register the account themselves.",
			Schema: mcpObj(map[string]any{
				"id":       sProp("integer", "program (company) id"),
				"domain":   sProp("string", "site the account belongs to"),
				"username": sProp("string", "email or username"),
				"password": sProp("string", "password (empty = the agent registers it)"),
				"note":     sProp("string", "role, e.g. attacker / victim / admin"),
			}, "id", "domain", "username"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "id")
				if err != nil {
					return nil, err
				}
				return mcpCall(ctx, api, http.MethodPost, "/api/programs/"+url.PathEscape(id)+"/credentials", nil, map[string]any{
					"domain": argStr(args, "domain"), "username": argStr(args, "username"), "password": argStr(args, "password"), "note": argStr(args, "note")})
			},
		},
		{
			Name:        "program_task_create",
			Description: "Launch a task from a program: it gets the program's scope (in and out), rules, headers, test accounts and recorded sessions; goal is the prompt for this run. Launch as many as wanted with different goals.",
			Schema: mcpObj(map[string]any{
				"id":                sProp("integer", "program (company) id"),
				"goal":              sProp("string", "what this task should do (the prompt)"),
				"name":              sProp("string", "short task name"),
				"description":       sProp("string", "optional background; default names the program and its scope"),
				"post_exploitation": sProp("boolean", "allow escalating confirmed vulns; default false"),
				"mode":              sProp("string", "chat-autonomy dial: 'manual' (default) = talking never resumes a paused/completed scan; 'semi_automatic' = a chat turn revives it"),
			}, "id", "goal"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "id")
				if err != nil {
					return nil, err
				}
				body := map[string]any{"goal": argStr(args, "goal"), "name": argStr(args, "name"), "description": argStr(args, "description")}
				if v, ok := argBool(args, "post_exploitation"); ok {
					body["post_exploitation"] = v
				}
				if v := argStr(args, "mode"); v != "" {
					body["mode"] = v
				}
				return mcpCall(ctx, api, http.MethodPost, "/api/programs/"+url.PathEscape(id)+"/tasks", nil, body)
			},
		},
	}
}

// mcpIntents lists a task's intents (optionally by state) as compact rows.
func (s *Server) mcpIntents(ctx context.Context, api mcpAPI, taskID, state, q, limit string) (any, error) {
	if limit == "" {
		limit = "50"
	}
	query := url.Values{"task": {taskID}, "kind": {"intent"}, "size": {limit}, "page": {"1"}}
	if state != "" {
		query.Set("state", state)
	}
	if q != "" {
		query.Set("q", q)
	}
	out, err := mcpCall(ctx, api, http.MethodGet, "/api/exploration/nodes", query, nil)
	if err != nil {
		return nil, err
	}
	m := asMap(out)
	var rows []map[string]any
	for _, n := range asSlice(m["items"]) {
		nm := asMap(n)
		row := pick(nm, "id", "state", "priority", "ts", "inherited")
		row["summary"] = clipStr(payloadSummary(nm["payload"]), 300)
		rows = append(rows, row)
	}
	return map[string]any{"intents": rows, "total": m["total"]}, nil
}

// latestOperatorQuestion finds the newest "OPERATOR INPUT REQUESTED" user row.
func latestOperatorQuestion(items []any) (text, worker string, ok bool) {
	var bestSeq float64 = -1
	for _, it := range items {
		m := asMap(it)
		if fmt.Sprint(m["kind"]) != "user" {
			continue
		}
		sum := fmt.Sprint(m["summary"])
		if !strings.HasPrefix(sum, operatorQuestionPrefix) {
			continue
		}
		seq, _ := m["seq"].(float64)
		if seq >= bestSeq {
			bestSeq = seq
			text = strings.TrimSpace(strings.TrimPrefix(sum, operatorQuestionPrefix))
			text = strings.TrimSuffix(text, "(this intent is pausing; reply here to resume it with your answer)")
			worker, ok = fmt.Sprint(m["worker"]), true
		}
	}
	return strings.TrimSpace(text), worker, ok
}

func projectScope(rows []any) []map[string]any {
	var out []map[string]any
	for _, r := range rows {
		rm := asMap(r)
		row := pick(rm, "id", "task_id", "kind", "domain", "net", "value", "company_name", "source")
		row["reason"] = clipStr(fmt.Sprint(nz(rm["reason"])), 160)
		out = append(out, row)
	}
	return out
}

func projectApproval(m map[string]any) map[string]any {
	row := pick(m, "id", "task_id", "agent_name", "tool_name", "status", "decision_source", "decided_by", "risk", "created_at")
	row["reason"] = clipStr(fmt.Sprint(nz(m["reason"])), 300)
	in := m["tool_input"]
	if b, err := json.Marshal(in); err == nil {
		row["tool_input"] = clipStr(string(b), 500)
	}
	return row
}

// payloadSummary extracts "summary" from a node payload (a JSON string or object).
func payloadSummary(p any) string {
	var obj map[string]any
	switch v := p.(type) {
	case string:
		_ = json.Unmarshal([]byte(v), &obj)
	case map[string]any:
		obj = v
	}
	if obj == nil {
		return fmt.Sprint(nz(p))
	}
	for _, k := range []string{"summary", "text", "title"} {
		if s, ok := obj[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// --- generic projections over decoded JSON ---

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func asSlice(v any) []any {
	switch s := v.(type) {
	case []any:
		return s
	case []map[string]any: // tool helpers return typed rows (mcpIntents)
		out := make([]any, len(s))
		for i, m := range s {
			out[i] = m
		}
		return out
	}
	return nil
}

func pick(m map[string]any, keys ...string) map[string]any {
	out := make(map[string]any, len(keys))
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			out[k] = v
		}
	}
	return out
}

func nz(v any) any {
	if v == nil {
		return ""
	}
	return v
}

func clipStr(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func mcpRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "mcp-" + hex.EncodeToString(b[:])
}
