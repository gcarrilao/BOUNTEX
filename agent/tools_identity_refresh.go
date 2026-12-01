package agent

import (
	"context"
	"encoding/json"
	"io"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/identity"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// identityRefresh re-establishes an identity's session headlessly: it replays a
// captured login request (from_seq) verbatim, harvests the fresh Set-Cookie into
// the identity's stored cookies, and re-checks liveness. No browser needed — this
// is the keep-alive mechanism for a role whose cookies expired. (A captured login
// request carries its own credentials; we do NOT inject the identity's stale
// session cookie, so the replay establishes a new session.)
func (t *ToolSet) identityRefresh() actool.CoreTool {
	schema := obj(map[string]any{
		"as":       str("identity handle whose session to refresh"),
		"from_seq": str("captured login exchange id to replay for re-login"),
	}, "as", "from_seq")
	return t.writeExpTool("identity_refresh", "Re-establish an identity's session headlessly by replaying a captured login request, harvesting the fresh cookies into the identity, and re-checking liveness.", schema,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				As      string `json:"as"`
				FromSeq string `json:"from_seq"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if t.idTraffic == nil {
				return actool.Errorf("identity_refresh needs traffic capture, which is off for this task"), nil
			}
			ident, err := t.ts.Identity(t.taskID, in.As)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}

			// Reconstruct the captured login request (inside the callback: the
			// body reader is only valid there).
			var method, urlStr string
			var headers []traffic.ReplayHeader
			var body []byte
			found := false
			if err := t.idTraffic.ReadEvidence(ctx, []string{in.FromSeq}, func(e traffic.EvidenceExchange) error {
				method, urlStr = e.Method, e.URL
				headers = parseReqHeaders(e.ReqHead)
				if e.Request != nil {
					body, _ = io.ReadAll(e.Request)
				}
				found = true
				return nil
			}); err != nil {
				return actool.Errorf("read login exchange " + in.FromSeq + ": " + err.Error()), nil
			}
			if !found {
				return actool.Errorf("login exchange " + in.FromSeq + " not found in capture"), nil
			}
			if urlStr == "" {
				return actool.Errorf("login exchange " + in.FromSeq + " has no URL to replay"), nil
			}

			if err := (gateScope{tool: "identity_refresh"}).InScope(ctx, urlStr); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res, err := t.idTraffic.Replay(ctx, traffic.ReplayRequest{Method: method, URL: urlStr, Headers: headers, Body: body})
			if err != nil {
				return actool.Errorf("replay login: " + err.Error()), nil
			}

			derived := identity.PartsFromHeads("", replayHeadersToHead(res.Headers))
			if derived.Cookie == "" {
				return actool.Errorf("login replay set no cookies (status " + strconv.Itoa(res.Status) + "); the captured login request may be stale — re-capture a fresh login"), nil
			}
			ident.Parts.Cookie = identity.MergeCookies(ident.Parts.Cookie, derived.Cookie)
			updated, err := t.ts.UpsertIdentity(t.taskID, identityInputFrom(ident))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}

			// Re-check liveness with the refreshed cookies (best-effort).
			sender := &identity.TrafficSender{Replayer: t.idTraffic, Scope: gateScope{tool: "identity_refresh"}}
			live, _ := (&identity.Service{Store: t.ts, Sender: sender}).Check(ctx, t.taskID, in.As)

			out := maskIdentity(updated)
			out["live"] = live
			out["cookies_refreshed"] = true
			return jsonResult(out)
		})
}

// parseReqHeaders turns a captured request head ("METHOD path HTTP/1.1\nKey: V\n…")
// into replay headers, dropping the request line and framing/hop-by-hop headers
// that Replay recomputes or rejects (Host is set from the URL).
func parseReqHeaders(reqHead string) []traffic.ReplayHeader {
	var out []traffic.ReplayHeader
	for i, line := range strings.Split(reqHead, "\n") {
		if i == 0 {
			continue // request line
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
		}
		out = append(out, traffic.ReplayHeader{Name: name, Value: strings.TrimSpace(line[c+1:])})
	}
	return out
}

// replayHeadersToHead renders response headers back into a raw head block so the
// identity cookie parser (PartsFromHeads) can read Set-Cookie out of them.
func replayHeadersToHead(hs []traffic.ReplayHeader) string {
	var b strings.Builder
	for _, h := range hs {
		b.WriteString(h.Name)
		b.WriteString(": ")
		b.WriteString(h.Value)
		b.WriteByte('\n')
	}
	return b.String()
}
