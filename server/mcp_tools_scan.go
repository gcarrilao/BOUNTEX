package server

// mcp_tools_scan.go — MCP tools for judging how a task's scan is going: one
// health snapshot, the live workers, the task-wide activity stream, coverage,
// facts and token spend. They measure and report; the caller judges.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"
)

func (s *Server) mcpAllTools() []mcpTool {
	return append(s.mcpTools(), s.mcpScanTools()...)
}

func (s *Server) mcpScanTools() []mcpTool {
	taskID := sProp("string", "task id")
	return []mcpTool{
		{
			Name: "task_health",
			Description: "One snapshot of how a task's scan is going: engine state (exploring/stalled/idle), workers in flight, " +
				"live LLM calls, seconds since last activity, deadline, LLM failover and planner state, intents by state, " +
				"blocked reasons, operator questions and approvals waiting, coverage, findings, tokens, tool calls, and " +
				"recent tool errors. Includes plain 'signals' (measured conditions worth a look).",
			Schema: mcpObj(map[string]any{"task_id": taskID}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				return s.mcpTaskHealth(ctx, api, id)
			},
		},
		{
			Name: "workers_status",
			Description: "What each running worker is doing right now: its intent, worker name, how long it has been running, " +
				"its last steps (tool, summary, errors) and its error count so far.",
			Schema: mcpObj(map[string]any{"task_id": taskID, "steps": sProp("integer", "last steps per worker (default 5, max 30)")}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				steps, _ := strconv.Atoi(argStr(args, "steps"))
				if steps <= 0 {
					steps = 5
				}
				return s.mcpWorkers(ctx, api, id, min(steps, 30))
			},
		},
		{
			Name: "activity_recent",
			Description: "The latest activity across ALL workers and the planner of a task (newest last): worker, intent, kind, tool, summary. " +
				"errors_only narrows to failed tool calls.",
			Schema: mcpObj(map[string]any{"task_id": taskID, "limit": sProp("integer", "items (default 60, max 300)"),
				"errors_only": sProp("boolean", "only is_error rows")}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				limit, _ := strconv.Atoi(argStr(args, "limit"))
				if limit <= 0 {
					limit = 60
				}
				errorsOnly, _ := argBool(args, "errors_only")
				items, err := s.mcpRecentActivity(ctx, api, id, min(limit, 300), errorsOnly)
				if err != nil {
					return nil, err
				}
				return map[string]any{"items": items, "count": len(items)}, nil
			},
		},
		{
			Name: "coverage_get",
			Description: "A task's coverage: share of in-scope assets tested by type, the coverage ledger (surface × risk area → " +
				"outcome, evidence), open gaps, unexamined surfaces, findings by class and the completeness verdict.",
			Schema: mcpObj(map[string]any{"task_id": taskID}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				return mcpCall(ctx, api, http.MethodGet, "/api/tasks/"+id+"/coverage", nil, nil)
			},
		},
		{
			Name:        "facts_list",
			Description: "Facts the workers established (what they learned: verified, negative, blocked, hypotheses), newest first, with outcome and source.",
			Schema: mcpObj(map[string]any{"task_id": taskID, "q": sProp("string", "text filter"),
				"limit": sProp("integer", "max items (default 50, max 200)"), "page": sProp("integer", "1-based page")}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				limit, _ := strconv.Atoi(argStr(args, "limit"))
				if limit <= 0 {
					limit = 50
				}
				page := argStr(args, "page")
				if page == "" {
					page = "1"
				}
				q := url.Values{"task": {id}, "kind": {"fact"}, "size": {strconv.Itoa(min(limit, 200))}, "page": {page}}
				if v := argStr(args, "q"); v != "" {
					q.Set("q", v)
				}
				out, err := mcpCall(ctx, api, http.MethodGet, "/api/exploration/nodes", q, nil)
				if err != nil {
					return nil, err
				}
				var rows []map[string]any
				for _, n := range asSlice(asMap(out)["items"]) {
					nm := asMap(n)
					p := payloadMap(nm["payload"])
					row := pick(nm, "id", "state", "ts", "inherited")
					row["summary"] = clipStr(fmt.Sprint(nz(p["summary"])), 400)
					for _, k := range []string{"outcome", "source", "test_dimension", "confidence", "subtype", "status", "hypothesis", "close_reason"} {
						if v, ok := p[k]; ok && v != nil && v != "" {
							row[k] = v
						}
					}
					rows = append(rows, row)
				}
				return map[string]any{"facts": rows, "total": asMap(out)["total"]}, nil
			},
		},
		{
			Name:        "token_usage",
			Description: "Token spend of a task by worker, by session (plan, main, intent:<id>) and total (completed runs only).",
			Schema:      mcpObj(map[string]any{"task_id": taskID}, "task_id"),
			Call: func(ctx context.Context, api mcpAPI, args map[string]any) (any, error) {
				id, err := argID(args, "task_id")
				if err != nil {
					return nil, err
				}
				return mcpCall(ctx, api, http.MethodGet, "/api/exploration/tokens", url.Values{"task": {id}}, nil)
			},
		},
	}
}

// mcpTaskIntents returns every intent of a task (bare-array form of /api/exploration/intents).
func mcpTaskIntents(ctx context.Context, api mcpAPI, id string) ([]map[string]any, error) {
	out, err := mcpCall(ctx, api, http.MethodGet, "/api/exploration/intents", url.Values{"task": {id}, "limit": {"500"}}, nil)
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	for _, n := range asSlice(out) {
		rows = append(rows, asMap(n))
	}
	return rows, nil
}

func (s *Server) mcpTaskHealth(ctx context.Context, api mcpAPI, id string) (any, error) {
	task, err := mcpCall(ctx, api, http.MethodGet, "/api/tasks/"+id, nil, nil)
	if err != nil {
		return nil, err
	}
	tm := asMap(task)
	now := time.Now().Unix()
	out := map[string]any{
		"task": pick(tm, "id", "name", "status", "paused", "queued", "target_gate", "goals_total", "goals_met",
			"in_flight", "findings", "tokens", "llm_failover_state", "llm_failover_reason", "planning"),
	}
	var signals []string

	if la, ok := tm["last_activity_unix"].(float64); ok && la > 0 {
		out["idle_seconds"] = now - int64(la)
	}
	if d, ok := tm["deadline_at"].(float64); ok && d > 0 {
		out["deadline_in_seconds"] = int64(d) - now
		if int64(d)-now < 600 {
			signals = append(signals, fmt.Sprintf("task deadline in %ds", int64(d)-now))
		}
	}
	if st, err := mcpCall(ctx, api, http.MethodGet, "/api/stats", url.Values{"task": {id}}, nil); err == nil {
		sm := asMap(st)
		out["engine"] = pick(asMap(sm["active_task"]), "engine_mode", "running", "in_flight", "llm_in_flight", "stalled")
		out["graph"] = sm["exploration"]
		if asMap(sm["active_task"])["stalled"] == true {
			signals = append(signals, "stalled: workers in flight, no live LLM call and silent > 120s")
		}
	}
	if fs, ok := tm["llm_failover_state"].(string); ok && fs == "chain_exhausted" {
		signals = append(signals, "LLM failover chain exhausted: "+fmt.Sprint(nz(tm["llm_failover_reason"])))
	}

	intents, err := mcpTaskIntents(ctx, api, id)
	if err == nil {
		byState := map[string]int{}
		blocked := map[string]int{}
		for _, it := range intents {
			st := fmt.Sprint(it["state"])
			byState[st]++
			if st == "blocked" {
				r := clipStr(fmt.Sprint(nz(it["blocked_reason"])), 160)
				if r == "" {
					r = "(no reason recorded)"
				}
				blocked[r]++
			}
		}
		out["intents_by_state"] = byState
		if len(blocked) > 0 {
			out["blocked_reasons"] = topCounts(blocked, 10)
		}
		if byState["paused"] > 0 {
			signals = append(signals, fmt.Sprintf("%d paused intent(s) — see operator_questions", byState["paused"]))
		}
		if byState["blocked"] > 0 {
			signals = append(signals, fmt.Sprintf("%d blocked intent(s)", byState["blocked"]))
		}
		status := fmt.Sprint(tm["status"])
		met, _ := tm["goals_met"].(float64)
		total, _ := tm["goals_total"].(float64)
		if status == "running" && byState["open"] == 0 && byState["running"] == 0 && met < total {
			signals = append(signals, "running with nothing open or in flight and goals unmet (planner idle?)")
		}
	}
	if oc, err := mcpCall(ctx, api, http.MethodGet, "/api/tasks/"+id+"/outcome", nil, nil); err == nil {
		out["outcome"] = pick(asMap(oc), "findings", "retests", "tool_calls", "skill_misses", "wall_seconds")
	}
	if cv, err := mcpCall(ctx, api, http.MethodGet, "/api/tasks/"+id+"/coverage", nil, nil); err == nil {
		cm := asMap(cv)
		c := pick(cm, "enabled", "denominator", "tested", "pct", "completeness", "findings_by_class")
		c["gaps"] = len(asSlice(cm["gaps"]))
		c["unexamined"] = len(asSlice(cm["unexamined"]))
		c["ledger_entries"] = len(asSlice(cm["entries"]))
		out["coverage"] = c
	}
	if ap, err := mcpCall(ctx, api, http.MethodGet, "/api/intercept/pending", nil, nil); err == nil {
		n := 0
		for _, p := range asSlice(asMap(ap)["pending"]) {
			if fmt.Sprint(asMap(p)["task_id"]) == id {
				n++
			}
		}
		out["approvals_pending"] = n
		if n > 0 {
			signals = append(signals, fmt.Sprintf("%d approval(s) waiting — see approvals_list", n))
		}
	}
	if recent, err := s.mcpRecentActivity(ctx, api, id, 200, false); err == nil {
		errs := map[string]int{}
		nErr := 0
		for _, a := range recent {
			if a["is_error"] == true {
				nErr++
				errs[fmt.Sprint(nz(a["tool"]))]++
			}
		}
		out["recent_steps"] = len(recent)
		out["recent_errors"] = nErr
		if nErr > 0 {
			out["recent_errors_by_tool"] = topCounts(errs, 10)
		}
		if len(recent) >= 20 && nErr*3 >= len(recent) {
			signals = append(signals, fmt.Sprintf("high tool error rate: %d of the last %d steps failed", nErr, len(recent)))
		}
	}
	if signals == nil {
		signals = []string{}
	}
	out["signals"] = signals
	return out, nil
}

func (s *Server) mcpWorkers(ctx context.Context, api mcpAPI, id string, steps int) (any, error) {
	intents, err := mcpTaskIntents(ctx, api, id)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var workers []map[string]any
	for _, it := range intents {
		if it["state"] != "running" {
			continue
		}
		iid := fmt.Sprint(it["id"])
		w := map[string]any{"intent_id": iid, "owner": it["owner"], "intent": clipStr(payloadSummary(it["payload"]), 300)}
		hist, herr := mcpCall(ctx, api, http.MethodGet, "/api/exploration/activity/history",
			url.Values{"task": {id}, "session": {"intent:" + iid}, "limit": {"200"}}, nil)
		if herr == nil {
			items := asSlice(asMap(hist)["items"])
			nErr, nTool := 0, 0
			var first, last string
			for i, a := range items {
				am := asMap(a)
				if i == 0 {
					first = fmt.Sprint(am["ts"])
				}
				last = fmt.Sprint(am["ts"])
				if am["kind"] == "tool_use" {
					nTool++
				}
				if am["is_error"] == true {
					nErr++
				}
				if w["worker"] == nil && am["worker"] != nil && am["worker"] != "" {
					w["worker"] = am["worker"]
				}
			}
			w["tool_calls"], w["errors"] = nTool, nErr
			if asMap(hist)["has_more"] == true {
				w["note"] = "counts cover the last 200 steps"
			}
			if t, err := time.Parse(time.RFC3339Nano, first); err == nil {
				w["running_seconds"] = int(now.Sub(t).Seconds())
			}
			if t, err := time.Parse(time.RFC3339Nano, last); err == nil {
				w["idle_seconds"] = int(now.Sub(t).Seconds())
			}
			var tail []map[string]any
			for _, a := range items[max(0, len(items)-steps):] {
				am := asMap(a)
				row := pick(am, "ts", "kind", "tool", "is_error")
				row["summary"] = clipStr(fmt.Sprint(nz(am["summary"])), 300)
				tail = append(tail, row)
			}
			w["last_steps"] = tail
		}
		workers = append(workers, w)
	}
	return map[string]any{"running": len(workers), "workers": workers}, nil
}

// mcpRecentActivity returns the newest task-wide activity rows (oldest first).
func (s *Server) mcpRecentActivity(ctx context.Context, api mcpAPI, id string, limit int, errorsOnly bool) ([]map[string]any, error) {
	// The planner session's history response carries the task-wide max activity id.
	h, err := mcpCall(ctx, api, http.MethodGet, "/api/exploration/activity/history",
		url.Values{"task": {id}, "session": {"plan"}, "limit": {"1"}}, nil)
	if err != nil {
		return nil, err
	}
	maxID, _ := asMap(h)["snapshot_cursor"].(float64)
	window := int64(limit) * 4
	if errorsOnly {
		window = int64(limit) * 40
	}
	window = min(window, 5000)
	since := max(int64(maxID)-window, 0)
	out, err := mcpCall(ctx, api, http.MethodGet, "/api/exploration/activity",
		url.Values{"task": {id}, "since": {strconv.FormatInt(since, 10)}, "limit": {strconv.FormatInt(window, 10)}}, nil)
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	for _, a := range asSlice(asMap(out)["items"]) {
		am := asMap(a)
		if errorsOnly && am["is_error"] != true {
			continue
		}
		if k := fmt.Sprint(am["kind"]); k == "thinking" && !errorsOnly {
			continue // reasoning rows are noise in a task-wide tail
		}
		row := pick(am, "seq", "ts", "worker", "intent_id", "kind", "tool", "is_error")
		row["summary"] = clipStr(fmt.Sprint(nz(am["summary"])), 300)
		rows = append(rows, row)
	}
	if len(rows) > limit {
		rows = rows[len(rows)-limit:]
	}
	return rows, nil
}

func payloadMap(p any) map[string]any {
	switch v := p.(type) {
	case map[string]any:
		return v
	case string:
		var m map[string]any
		if err := json.Unmarshal([]byte(v), &m); err == nil && m != nil {
			return m
		}
	}
	return map[string]any{}
}

type countRow struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

func topCounts(m map[string]int, n int) []countRow {
	rows := make([]countRow, 0, len(m))
	for k, v := range m {
		rows = append(rows, countRow{k, v})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Key < rows[j].Key
	})
	if len(rows) > n {
		rows = rows[:n]
	}
	return rows
}
