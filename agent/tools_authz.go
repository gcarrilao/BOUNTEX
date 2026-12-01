package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"

	"github.com/Autumn-27/artex/authz"
	"github.com/Autumn-27/artex/identity"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// authzMatrix replays a captured request as several identities and flags
// access-control leads (BOLA/BFLA): an attacker identity reaching a resource the
// baseline (owner) identity holds. It is deterministic and makes no semantic
// judgement — it returns leads the planner confirms and records with
// report_finding (engine computes breadth, the model judges; ADR 0006).
//
// The captured request's own Cookie/Authorization are stripped before replay, so
// each identity's sealed parts (P0b SendAs) are what differentiates the probes.
func (t *ToolSet) authzMatrix() actool.CoreTool {
	schema := obj(map[string]any{
		"from_seq": str("captured request (exchange id) to replay as each identity"),
		"baseline": str("owner identity handle that legitimately holds the resource"),
		"as":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "attacker identity handles to test against the baseline"},
		"control":  str("optional anonymous identity handle; if it sees the same response the endpoint is public and is skipped"),
	}, "from_seq", "baseline", "as")
	return t.writeExpTool("authz_matrix", "Replay a captured request as several identities and flag access-control leads (BOLA/BFLA): an attacker identity reaching a resource the owner holds. Returns leads to confirm and report_finding.", schema,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				FromSeq  string   `json:"from_seq"`
				Baseline string   `json:"baseline"`
				As       []string `json:"as"`
				Control  string   `json:"control"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if t.idTraffic == nil {
				return actool.Errorf("authz_matrix needs traffic capture, which is off for this task"), nil
			}
			if len(in.As) == 0 {
				return actool.Errorf("authz_matrix needs at least one attacker identity in 'as'"), nil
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

			req := identity.Request{Method: method, URL: urlStr, Headers: headers, Body: body}
			sender := &identity.TrafficSender{Replayer: t.idTraffic, Scope: gateScope{tool: "authz_matrix"}}
			probe := func(idName string) authz.Cell {
				ident, err := t.ts.Identity(t.taskID, idName)
				if err != nil {
					return authz.Cell{Identity: idName, Err: err.Error()}
				}
				resp, err := sender.SendAs(ctx, ident, req)
				if err != nil {
					return authz.Cell{Identity: idName, Err: err.Error()}
				}
				return authz.Cell{Identity: idName, Status: resp.Status, BodyLen: len(resp.Body), Body8: bodyFingerprint(resp.Body)}
			}

			leads := authz.Matrix(in.Baseline, in.As, in.Control, probe)
			out := map[string]any{
				"from_seq": in.FromSeq,
				"baseline": in.Baseline,
				"url":      urlStr,
				"method":   method,
				"leads":    leadsOut(leads),
			}
			if len(leads) == 0 {
				out["note"] = "no access-control leads: attackers were denied, the owner did not hold the resource, or the endpoint is public"
			}
			return jsonResult(out)
		})
}

type authzLeadOut struct {
	Attacker          string `json:"attacker"`
	CrossPrincipal2xx bool   `json:"cross_principal_2xx"`
	SameOnProtected   bool   `json:"same_on_protected"`
	BaselineStatus    int    `json:"baseline_status"`
	AttackerStatus    int    `json:"attacker_status"`
	BaselineLen       int    `json:"baseline_len"`
	AttackerLen       int    `json:"attacker_len"`
}

func leadsOut(leads []authz.Lead) []authzLeadOut {
	out := make([]authzLeadOut, 0, len(leads))
	for _, l := range leads {
		out = append(out, authzLeadOut{
			Attacker:          l.Attacker,
			CrossPrincipal2xx: l.Flags.CrossPrincipal2xx,
			SameOnProtected:   l.Flags.SameOnProtected,
			BaselineStatus:    l.Baseline.Status,
			AttackerStatus:    l.AttackerCell.Status,
			BaselineLen:       l.Baseline.BodyLen,
			AttackerLen:       l.AttackerCell.BodyLen,
		})
	}
	return out
}

// bodyFingerprint is a short, stable fingerprint of a response body for equality
// comparison across identities (same_on_protected).
func bodyFingerprint(b string) string {
	if b == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(b))
	return hex.EncodeToString(sum[:8])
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
