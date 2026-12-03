package agent

import (
	"context"
	"encoding/json"
	"io"
	"strings"

	"github.com/Autumn-27/artex/authz"
	"github.com/Autumn-27/artex/identity"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// authzJudgeNote tells the worker how to read authz_matrix output. The tool
// measures; the worker that designed the test decides (and a retester confirms).
const authzJudgeNote = "These are measurements, not verdicts. You designed this test, so you judge it: " +
	"a probe reached the owner's object when owner_markers_found is non-empty or the diff shows the owner's " +
	"object fields (ids, emails, amounts) unchanged under a different identity. A probe that returns its OWN " +
	"data (e.g. /me, a list scoped to the caller), a soft denial (deny_markers_found, success:false, an error " +
	"body on 200) or an empty list is not a finding. When a control identity also sees the object, it is " +
	"public, unless it should not be. If it is a real access-control flaw, record it with report_finding and " +
	"traffic_refs [{traffic_id: baseline.exchange_id, role: \"baseline\"}, {traffic_id: <probe>.exchange_id, role: \"proof\"}]."

func isMutatingMethod(m string) bool {
	switch strings.ToUpper(strings.TrimSpace(m)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

// authzMatrix replays one captured request as a baseline (owner) identity and
// several other identities, and returns per-identity measurements against the
// baseline: status, size, similarity, a JSON leaf diff, the markers the worker
// asked to look for, and the exact capture id of every probe. It makes no
// judgement and records nothing: the worker reads the observations, decides,
// and records a confirmed flaw with report_finding using those capture ids.
//
// The captured request's own Cookie/Authorization are stripped before replay, so
// each identity's sealed parts (SendAs) are what differentiates the probes.
func (t *ToolSet) authzMatrix() actool.CoreTool {
	strList := func(desc string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
	}
	schema := obj(map[string]any{
		"from_seq": str("captured request (exchange id) to replay as each identity"),
		"baseline": str("owner identity handle that legitimately holds the resource"),
		"as":       strList("other identity handles to replay the request as (attacker, lower role, other tenant)"),
		"control":  str("optional anonymous/unauthenticated identity handle, measured like the others"),
		"expect": obj(map[string]any{
			"owner_markers": strList("values that belong to the baseline's object (its id, email, a canary you planted); reported when they appear in another identity's response"),
			"deny_markers":  strList("values that mean denied even on a 2xx, e.g. \"not authorized\""),
		}),
		"allow_mutating": map[string]any{"type": "boolean", "description": "default true. Set false to refuse replaying a POST/PUT/PATCH/DELETE (it is sent once per identity and may change state). For mutating methods the other identities are probed first and the baseline last, so the owner's send cannot change or delete the object before they are measured"},
	}, "from_seq", "baseline", "as")
	return t.writeExpTool("authz_matrix", "Replay a captured request as a baseline (owner) identity and other identities, and return per-identity measurements against the baseline (status, similarity, JSON diff, owner/deny markers you supply, exact capture ids). It judges nothing and records nothing: you decide whether a probe reached the owner's data, and record confirmed flaws with report_finding.", schema,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				FromSeq       string       `json:"from_seq"`
				Baseline      string       `json:"baseline"`
				As            []string     `json:"as"`
				Control       string       `json:"control"`
				Expect        authz.Expect `json:"expect"`
				AllowMutating *bool        `json:"allow_mutating"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if t.idTraffic == nil {
				return actool.Errorf("authz_matrix needs traffic capture, which is off for this task"), nil
			}
			if strings.TrimSpace(in.Baseline) == "" {
				return actool.Errorf("authz_matrix needs a 'baseline' identity"), nil
			}
			var others []string
			for _, a := range in.As {
				if a = strings.TrimSpace(a); a != "" && a != in.Baseline && a != in.Control {
					others = append(others, a)
				}
			}
			if len(others) == 0 {
				return actool.Errorf("authz_matrix needs at least one identity in 'as' other than the baseline and control"), nil
			}

			// Reconstruct the captured request, stripping its own auth so SendAs
			// injects each identity's parts instead.
			var method, urlStr string
			var headers map[string]string
			var body []byte
			found := false
			if err := t.idTraffic.ReadEvidence(ctx, []string{in.FromSeq}, func(e traffic.EvidenceExchange) error {
				method, urlStr = e.Method, e.URL
				headers = reqHeaderMap(e.ReqHead, true)
				if e.Request != nil {
					body, _ = io.ReadAll(e.Request)
				}
				found = true
				return nil
			}); err != nil {
				return actool.Errorf("read exchange " + in.FromSeq + ": " + err.Error()), nil
			}
			if !found || urlStr == "" {
				return actool.Errorf("exchange " + in.FromSeq + " not found or has no URL"), nil
			}
			mutating := isMutatingMethod(method)
			if mutating && in.AllowMutating != nil && !*in.AllowMutating {
				return actool.Errorf(strings.ToUpper(method) + " not sent: allow_mutating is false. Omit it (default true) to replay the state-changing request, or test a read (GET) of the same object instead."), nil
			}

			req := identity.Request{Method: method, URL: urlStr, Headers: headers, Body: body}
			sender := &identity.TrafficSender{Replayer: t.idTraffic, Scope: gateScope{tool: "authz_matrix"}}
			probe := func(idName string) authz.Probe {
				ident, err := t.ts.Identity(t.taskID, idName)
				if err != nil {
					return authz.Probe{Identity: idName, Err: err.Error()}
				}
				resp, err := sender.SendAs(ctx, ident, req)
				if err != nil {
					return authz.Probe{Identity: idName, Err: err.Error()}
				}
				return authz.Probe{
					Identity:    idName,
					Status:      resp.Status,
					ContentType: resp.Headers["Content-Type"],
					Body:        resp.Body,
					Truncated:   resp.Truncated,
					ExchangeID:  resp.ExchangeID,
				}
			}

			// Reads: baseline first (the reference). Mutations: everyone else
			// first and the baseline last, so the owner's own send cannot change
			// or delete the object before the others are measured.
			var base authz.Probe
			var probes []authz.Probe
			var ctrl *authz.Probe
			order := []string{}
			if !mutating {
				base = probe(in.Baseline)
				order = append(order, in.Baseline)
			}
			for _, a := range others {
				probes = append(probes, probe(a))
				order = append(order, a)
			}
			if in.Control != "" {
				c := probe(in.Control)
				ctrl = &c
				order = append(order, in.Control)
			}
			if mutating {
				base = probe(in.Baseline)
				order = append(order, in.Baseline)
			}

			obs := make([]authz.Observation, 0, len(probes))
			for _, p := range probes {
				obs = append(obs, authz.Observe(base, p, in.Expect))
			}
			out := map[string]any{
				"from_seq":     in.FromSeq,
				"method":       method,
				"url":          urlStr,
				"probe_order":  order,
				"baseline":     authz.BaselineView(base, in.Expect),
				"probes":       obs,
				"how_to_judge": authzJudgeNote,
			}
			if ctrl != nil {
				out["control"] = authz.Observe(base, *ctrl, in.Expect)
			}
			if base.Err == "" && (base.Status < 200 || base.Status >= 300) {
				out["baseline_note"] = "the baseline did not get a 2xx, so it may not hold this object (or its session is stale: identity_check)"
			}
			if len(in.Expect.OwnerMarkers) == 0 {
				out["tip"] = "pass expect.owner_markers (the owner's object id, email or a planted canary) to have their presence in other identities' responses reported"
			}
			return jsonResult(out)
		})
}

// reqHeaderMap parses a captured request head into a header map, dropping the
// request line and framing/hop-by-hop headers; when stripAuth is set it also
// drops Cookie and Authorization (so a per-identity send supplies its own).
func reqHeaderMap(reqHead string, stripAuth bool) map[string]string {
	m := map[string]string{}
	for i, line := range strings.Split(reqHead, "\n") {
		if i == 0 {
			continue
		}
		line = strings.TrimRight(line, "\r")
		c := strings.IndexByte(line, ':')
		if c <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:c])
		switch strings.ToLower(name) {
		case "host", "content-length", "connection", "proxy-connection", "transfer-encoding", "te", "upgrade":
			continue
		case "cookie", "authorization":
			if stripAuth {
				continue
			}
		}
		m[name] = strings.TrimSpace(line[c+1:])
	}
	return m
}
