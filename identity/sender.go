package identity

import (
	"context"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// Replayer is the slice of *traffic.Traffic the sender uses, as an interface so
// it can be faked (tests) or supplied as a narrower capture handle.
// *traffic.Traffic satisfies it (traffic/replay.go).
type Replayer interface {
	Replay(ctx context.Context, req traffic.ReplayRequest) (traffic.ReplayResult, error)
}

// ScopeChecker enforces the ONE hard boundary the identity layer keeps: a send
// as an identity must target an in-scope host. Scope is authorized-target
// safety, not a creativity tax — an identity never narrows action *within* scope
// (docs/app-context-layer.md, "additive, never limiting"). InScope returns a
// non-nil error to refuse. A nil ScopeChecker means the caller already gated the
// request upstream (e.g. a gated dialer).
type ScopeChecker interface {
	InScope(ctx context.Context, rawURL string) error
}

// TrafficSender implements Sender over ARTEX's capture-routed Replay, scope-gated.
// Every send is recorded by the proxy exactly like live traffic, so the exchange
// feeds the graph/evidence like any other.
type TrafficSender struct {
	Replayer Replayer
	Scope    ScopeChecker // nil = gated elsewhere
}

// NewTrafficSender wires the sender over a live *traffic.Traffic and a scope gate.
func NewTrafficSender(t *traffic.Traffic, scope ScopeChecker) *TrafficSender {
	return &TrafficSender{Replayer: t, Scope: scope}
}

// SendAs issues req AS ident: scope-check, then inject only the identity's sealed
// parts (Cookie / Authorization / extra headers) on top of any caller headers,
// send through the capture proxy, and return the captured response.
func (s *TrafficSender) SendAs(ctx context.Context, ident db.Identity, req Request) (Response, error) {
	if s.Scope != nil {
		if err := s.Scope.InScope(ctx, req.URL); err != nil {
			return Response{}, fmt.Errorf("identity send blocked by scope: %w", err)
		}
	}
	rr := traffic.ReplayRequest{
		Method: strings.ToUpper(strings.TrimSpace(req.Method)),
		URL:    req.URL,
		Body:   req.Body,
	}
	if rr.Method == "" {
		rr.Method = "GET"
	}
	// Caller headers first, then the identity's sealed parts on top so the
	// identity's auth material wins over anything the caller set.
	for k, v := range req.Headers {
		if strings.TrimSpace(k) == "" {
			continue
		}
		rr.Headers = append(rr.Headers, traffic.ReplayHeader{Name: k, Value: v})
	}
	rr.Headers = append(rr.Headers, PartHeaders(ident.Parts)...)

	res, err := s.Replayer.Replay(ctx, rr)
	if err != nil {
		return Response{}, err
	}
	out := Response{Status: res.Status, Body: replayBody(res.Raw), Truncated: res.Truncated, ExchangeID: res.ExchangeID}
	if len(res.Headers) > 0 {
		out.Headers = make(map[string]string, len(res.Headers))
		for _, h := range res.Headers {
			if _, seen := out.Headers[h.Name]; !seen {
				out.Headers[h.Name] = h.Value
			}
		}
	}
	return out, nil
}

// PartHeaders renders an identity's sealed parts as request headers: Cookie,
// Authorization: Bearer <tok>, then arbitrary extra headers.
func PartHeaders(p db.IdentityParts) []traffic.ReplayHeader {
	var out []traffic.ReplayHeader
	if c := strings.TrimSpace(p.Cookie); c != "" {
		out = append(out, traffic.ReplayHeader{Name: "Cookie", Value: c})
	}
	if b := strings.TrimSpace(p.Bearer); b != "" {
		if !strings.HasPrefix(strings.ToLower(b), "bearer ") {
			b = "Bearer " + b
		}
		out = append(out, traffic.ReplayHeader{Name: "Authorization", Value: b})
	}
	for k, v := range p.Headers {
		if strings.TrimSpace(k) == "" {
			continue
		}
		out = append(out, traffic.ReplayHeader{Name: k, Value: v})
	}
	return out
}

// replayBody extracts the response body from ReplayResult.Raw, whose format is
//
//	"<proto> <status>\n<header lines each ending \n>\n<body>"
//
// (traffic/replay.go:315 + headerLines). The body therefore begins after the
// first blank line.
func replayBody(raw string) string {
	if i := strings.Index(raw, "\n\n"); i >= 0 {
		return raw[i+2:]
	}
	return ""
}
