package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/identity"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// identityTraffic is the narrow slice of *traffic.Traffic the identity_* tools
// need: send a request as an identity (Replay) and read a captured exchange to
// mint parts from_seq (ReadEvidence). *traffic.Traffic satisfies it. Kept an
// interface so tools.go need not import traffic and the handle stays mockable.
type identityTraffic interface {
	Replay(ctx context.Context, req traffic.ReplayRequest) (traffic.ReplayResult, error)
	ReadEvidence(ctx context.Context, ids []string, consume func(traffic.EvidenceExchange) error) error
	// LatestExchangeID recovers the capture id of a just-replayed request (Replay
	// records it but returns no id), so authz_matrix can bind baseline/proof evidence.
	LatestExchangeID(host, path string, sinceTS int64) (string, bool, error)
	// Search lists captured exchanges (newest first; empty host = all hosts), used
	// by authz_candidates to mine authz-worthy endpoints from traffic.
	Search(host string, page, size int) ([]traffic.ExchangeMeta, error)
}

// SetIdentityTraffic wires the capture handle used by the identity_* tools.
func (t *ToolSet) SetIdentityTraffic(tr identityTraffic) { t.idTraffic = tr }

// gateScope adapts the task's target gate to identity.ScopeChecker: an identity
// send is allowed only to an in-scope host. Scope is the one hard boundary the
// identity layer keeps (authorized-target safety); it never narrows action
// within scope. Gate off / no scope in ctx ⇒ allowed (GateRenderedURL returns a
// zero result), so identities stay additive, never limiting.
type gateScope struct{ tool string }

func (g gateScope) InScope(ctx context.Context, rawURL string) error {
	res := intercept.GateRenderedURL(ctx, g.tool, rawURL)
	if res.Code != "" {
		msg := res.Reason
		if msg == "" {
			msg = res.Code
		}
		return fmt.Errorf("%s: %s", res.Code, msg)
	}
	return nil
}

// identitySet creates or updates a role-bearing identity: its sealed session
// material (cookie/bearer/headers, or minted from a captured logged-in exchange
// via from_seq), its host scope, an optional principal (decoded from the bearer),
// and an optional auth_check liveness probe. Secrets are never echoed back.
func (t *ToolSet) identitySet() actool.CoreTool {
	schema := obj(map[string]any{
		"as":              str("identity handle / role name, e.g. owner, attacker, anon"),
		"host":            str("scheme://host[:port] the identity is scoped to (optional if from_seq is given)"),
		"cookie":          str("Cookie header value to send as this identity"),
		"bearer":          str("bearer token (without the 'Bearer ' prefix)"),
		"headers":         map[string]any{"type": "object", "description": "extra request headers", "additionalProperties": map[string]any{"type": "string"}},
		"from_seq":        str("captured exchange id to mint cookie/bearer from (a logged-in request)"),
		"principal_claim": str("JWT claim to decode from the bearer as the principal/role, e.g. sub"),
		"auth_check":      obj(map[string]any{"url": str("liveness GET URL"), "status": intp("expected status"), "expr": str("substring expected in body")}, "url"),
		"note":            str("free-text note"),
	}, "as")
	return t.writeExpTool("identity_set", "Create or update a role-bearing identity (sealed cookie/bearer/headers) for role-aware testing; mint it from a captured logged-in exchange with from_seq.", schema,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				As        string            `json:"as"`
				Host      string            `json:"host"`
				Cookie    string            `json:"cookie"`
				Bearer    string            `json:"bearer"`
				Headers   map[string]string `json:"headers"`
				FromSeq   string            `json:"from_seq"`
				Principal string            `json:"principal_claim"`
				AuthCheck *struct {
					URL    string `json:"url"`
					Status int    `json:"status"`
					Expr   string `json:"expr"`
				} `json:"auth_check"`
				Note string `json:"note"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if in.Host == "" && in.FromSeq == "" {
				return actool.Errorf("identity_set needs host (or from_seq to derive it)"), nil
			}
			parts := db.IdentityParts{Cookie: in.Cookie, Bearer: in.Bearer, Headers: in.Headers}
			if in.FromSeq != "" {
				if t.idTraffic == nil {
					return actool.Errorf("identity_set from_seq needs traffic capture, which is off for this task"), nil
				}
				var ex traffic.EvidenceExchange
				found := false
				if err := t.idTraffic.ReadEvidence(ctx, []string{in.FromSeq}, func(e traffic.EvidenceExchange) error {
					ex, found = e, true
					return nil
				}); err != nil {
					return actool.Errorf("read exchange " + in.FromSeq + ": " + err.Error()), nil
				}
				if !found {
					return actool.Errorf("exchange " + in.FromSeq + " not found in capture"), nil
				}
				derived := identity.PartsFromHeads(ex.ReqHead, ex.RespHead)
				if parts.Cookie == "" {
					parts.Cookie = derived.Cookie
				}
				if parts.Bearer == "" {
					parts.Bearer = derived.Bearer
				}
				if len(parts.Headers) == 0 {
					parts.Headers = derived.Headers
				}
				if in.Host == "" {
					in.Host = hostFromURL(ex.URL)
				}
			}
			if in.Host == "" {
				return actool.Errorf("identity_set could not determine host; pass host explicitly"), nil
			}
			input := db.IdentityInput{Name: in.As, Host: in.Host, Parts: parts, Source: "agent", Note: in.Note}
			if in.AuthCheck != nil && in.AuthCheck.URL != "" {
				input.AuthCheck = &db.AuthCheck{URL: in.AuthCheck.URL, Status: in.AuthCheck.Status, Expr: in.AuthCheck.Expr}
			}
			if in.Principal != "" && parts.Bearer != "" {
				if val, err := identity.ExtractJWTClaim(parts.Bearer, in.Principal); err == nil {
					input.PrincipalKind = "jwt_claim"
					input.PrincipalKey = val
				}
			}
			ident, err := t.ts.UpsertIdentity(t.taskID, input)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(maskIdentity(ident))
		})
}

// identityList lists the task's identities with secrets masked.
func (t *ToolSet) identityList() actool.CoreTool {
	return t.readExpTool("identity_list", "List the task's identities (roles) with their principal, host and liveness; secret material is masked.", obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			list, err := t.ts.Identities(t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(list))
			for _, id := range list {
				out = append(out, maskIdentity(id))
			}
			return jsonResult(out)
		})
}

// identityCheck probes whether an identity is still logged in (its auth_check),
// records the verdict, and reports it. A stale verdict is informational, not a
// failure — it is the signal to refresh the session, never a block on action.
func (t *ToolSet) identityCheck() actool.CoreTool {
	return t.writeExpTool("identity_check", "Probe whether an identity is still logged in (runs its auth_check as that identity) and record the liveness verdict.", obj(map[string]any{"as": str("identity handle to check")}, "as"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				As string `json:"as"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if t.idTraffic == nil {
				return actool.Errorf("identity_check needs traffic capture, which is off for this task"), nil
			}
			sender := &identity.TrafficSender{Replayer: t.idTraffic, Scope: gateScope{tool: "identity_check"}}
			svc := &identity.Service{Store: t.ts, Sender: sender}
			live, err := svc.Check(ctx, t.taskID, in.As)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"name": in.As, "live": live})
		})
}

// identityForget deletes an identity by handle.
func (t *ToolSet) identityForget() actool.CoreTool {
	return t.writeExpTool("identity_forget", "Delete an identity by its handle.", obj(map[string]any{"as": str("identity handle to forget")}, "as"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				As string `json:"as"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			id, err := t.ts.Identity(t.taskID, in.As)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := t.ts.DeleteIdentity(t.taskID, id.ID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"forgot": in.As})
		})
}

// maskIdentity renders an identity for the model WITHOUT its secret material:
// presence flags and header names only, never the cookie/bearer values.
func maskIdentity(id db.Identity) map[string]any {
	names := make([]string, 0, len(id.Parts.Headers))
	for k := range id.Parts.Headers {
		names = append(names, k)
	}
	sort.Strings(names)
	return map[string]any{
		"name":           id.Name,
		"host":           id.Host,
		"live":           id.Live,
		"principal_kind": id.PrincipalKind,
		"principal_key":  id.PrincipalKey,
		"has_cookie":     id.Parts.Cookie != "",
		"has_bearer":     id.Parts.Bearer != "",
		"header_names":   names,
		"auth_check":     id.AuthCheck != nil,
		"source":         id.Source,
		"note":           id.Note,
	}
}

func hostFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
