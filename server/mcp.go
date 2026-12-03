package server

// mcp.go — BOUNTEX as an MCP server (streamable HTTP transport, JSON responses).
//
// Mounted at /api/mcp-server (/api/mcp manages the MCP servers BOUNTEX
// consumes), so it sits behind the same cors(requireAuth(...)) chain
// as the rest of the API: the MCP client authenticates with the same bearer JWT
// as the web UI, and every tool call is dispatched as an internal request to an
// existing /api route carrying the caller's Authorization header. The MCP layer
// therefore adds no authority of its own: validation, auditing (decided_by) and
// errors are exactly the UI's.
//
// Transport: each POST carries one JSON-RPC 2.0 message (or a batch); requests
// get an application/json response, notifications get 202. No server-initiated
// stream is offered, so GET answers 405 (allowed by the spec).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

const (
	mcpProtocolLatest = "2025-06-18"
	mcpMaxResultBytes = 200_000 // keep tool results within a client's context budget
)

var mcpSupportedProtocols = map[string]bool{"2025-06-18": true, "2025-03-26": true, "2024-11-05": true}

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

// mcpAPI performs an internal call to the authenticated /api handler on behalf
// of the MCP caller. It returns the HTTP status and the decoded JSON body (or
// the raw text when the body is not JSON).
type mcpAPI func(ctx context.Context, method, path string, query url.Values, body any) (int, any, error)

// mcpTool is one tool exposed to MCP clients.
type mcpTool struct {
	Name        string
	Description string
	Schema      map[string]any
	Call        func(ctx context.Context, api mcpAPI, args map[string]any) (any, error)
}

// mcpToolError is returned by a tool to report a failure as a tool result
// (isError: true) rather than a protocol error, so the model can read it.
type mcpToolError struct{ msg string }

func (e mcpToolError) Error() string { return e.msg }

func mcpErrf(format string, a ...any) error { return mcpToolError{fmt.Sprintf(format, a...)} }

// handleMCP serves POST /api/mcp-server (and answers GET/DELETE with 405).
func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		log.Printf("[mcp] %s %s → 405 (no server stream)", r.Method, r.URL.Path)
		w.Header().Set("Allow", "POST")
		writeErr(w, http.StatusMethodNotAllowed, "this MCP endpoint offers no server-initiated stream; POST JSON-RPC messages")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeErr(w, 400, "read body: "+err.Error())
		return
	}
	raw = bytes.TrimSpace(raw)
	api := s.mcpCaller(r)

	if len(raw) > 0 && raw[0] == '[' {
		var batch []mcpRequest
		if err := json.Unmarshal(raw, &batch); err != nil {
			writeJSON(w, 200, mcpResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &mcpError{-32700, "parse error"}})
			return
		}
		var out []mcpResponse
		for _, m := range batch {
			if resp, ok := s.mcpDispatch(r.Context(), api, m); ok {
				out = append(out, resp)
			}
		}
		if len(out) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeJSON(w, 200, out)
		return
	}

	var m mcpRequest
	if err := json.Unmarshal(raw, &m); err != nil {
		writeJSON(w, 200, mcpResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &mcpError{-32700, "parse error"}})
		return
	}
	log.Printf("[mcp] %s", m.Method)
	resp, ok := s.mcpDispatch(r.Context(), api, m)
	if !ok {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, 200, resp)
}

// mcpDispatch handles one JSON-RPC message. ok is false for a notification
// (no id), which gets no response.
func (s *Server) mcpDispatch(ctx context.Context, api mcpAPI, m mcpRequest) (mcpResponse, bool) {
	isNotification := len(m.ID) == 0 || string(m.ID) == "null"
	resp := mcpResponse{JSONRPC: "2.0", ID: m.ID}
	switch m.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(m.Params, &p)
		version := mcpProtocolLatest
		if mcpSupportedProtocols[p.ProtocolVersion] {
			version = p.ProtocolVersion
		}
		resp.Result = map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "bountex", "version": BuildVersion},
			"instructions": "BOUNTEX control: create and steer bug-bounty tasks, answer the agents' operator questions, " +
				"decide target approvals, and read findings, activity and captured traffic. Every call acts as the " +
				"logged-in operator through the same API the web UI uses.",
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		tools := s.mcpAllTools()
		list := make([]map[string]any, 0, len(tools))
		for _, t := range tools {
			list = append(list, map[string]any{"name": t.Name, "description": t.Description, "inputSchema": t.Schema})
		}
		resp.Result = map[string]any{"tools": list}
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(m.Params, &p); err != nil {
			resp.Error = &mcpError{-32602, "invalid params: " + err.Error()}
			break
		}
		tool, found := s.mcpToolByName(p.Name)
		if !found {
			resp.Error = &mcpError{-32602, "unknown tool: " + p.Name}
			break
		}
		if p.Arguments == nil {
			p.Arguments = map[string]any{}
		}
		out, err := tool.Call(ctx, api, p.Arguments)
		resp.Result = mcpToolResult(out, err)
	default:
		if strings.HasPrefix(m.Method, "notifications/") {
			return resp, false
		}
		resp.Error = &mcpError{-32601, "method not found: " + m.Method}
	}
	if isNotification {
		return resp, false
	}
	return resp, true
}

// mcpToolResult renders a tool's output as MCP content: JSON text, clipped.
func mcpToolResult(out any, err error) map[string]any {
	if err != nil {
		return map[string]any{"content": []map[string]any{{"type": "text", "text": err.Error()}}, "isError": true}
	}
	var text string
	switch v := out.(type) {
	case string:
		text = v
	default:
		b, merr := json.MarshalIndent(v, "", "  ")
		if merr != nil {
			text = fmt.Sprint(v)
		} else {
			text = string(b)
		}
	}
	if len(text) > mcpMaxResultBytes {
		text = text[:mcpMaxResultBytes] + "\n… [truncated: narrow the query (limit, filters) to see the rest]"
	}
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
}

func (s *Server) mcpToolByName(name string) (mcpTool, bool) {
	for _, t := range s.mcpAllTools() {
		if t.Name == name {
			return t, true
		}
	}
	return mcpTool{}, false
}

// mcpCaller returns an mcpAPI that replays calls into the authenticated API
// handler with the MCP caller's bearer token.
func (s *Server) mcpCaller(orig *http.Request) mcpAPI {
	auth := orig.Header.Get("Authorization")
	return func(ctx context.Context, method, path string, query url.Values, body any) (int, any, error) {
		h := s.mcpAPIHandler
		if h == nil {
			return 0, nil, fmt.Errorf("api handler not ready")
		}
		var rd io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				return 0, nil, err
			}
			rd = bytes.NewReader(b)
		}
		u := path
		if len(query) > 0 {
			u += "?" + query.Encode()
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rd)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", auth)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.RemoteAddr = orig.RemoteAddr
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var decoded any
		if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
			decoded = rec.Body.String()
		}
		return rec.Code, decoded, nil
	}
}

// mcpCall is the common tool path: call the API and turn a non-2xx into a
// readable tool error.
func mcpCall(ctx context.Context, api mcpAPI, method, path string, query url.Values, body any) (any, error) {
	code, out, err := api(ctx, method, path, query, body)
	if err != nil {
		return nil, mcpErrf("%s %s: %v", method, path, err)
	}
	if code < 200 || code >= 300 {
		msg := fmt.Sprint(out)
		if m, ok := out.(map[string]any); ok {
			if e, ok := m["error"]; ok {
				msg = fmt.Sprint(e)
			}
		}
		return nil, mcpErrf("%s %s → HTTP %d: %s", method, path, code, msg)
	}
	return out, nil
}

// --- argument helpers ---

func argStr(args map[string]any, k string) string {
	switch v := args[k].(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case json.Number:
		return v.String()
	}
	return ""
}

func argID(args map[string]any, k string) (string, error) {
	v := argStr(args, k)
	if v == "" {
		return "", mcpErrf("missing required argument %q", k)
	}
	if strings.ContainsAny(v, "/?#") {
		return "", mcpErrf("invalid %q", k)
	}
	return v, nil
}

func argBool(args map[string]any, k string) (bool, bool) {
	v, ok := args[k].(bool)
	return v, ok
}

// passQuery copies the listed scalar arguments into a query string.
func passQuery(args map[string]any, keys ...string) url.Values {
	q := url.Values{}
	for _, k := range keys {
		if v := argStr(args, k); v != "" {
			q.Set(k, v)
		}
	}
	return q
}

// schema builds a JSON schema object; required names are listed explicitly.
func mcpObj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		sort.Strings(required)
		m["required"] = required
	}
	return m
}

func sProp(t, desc string) map[string]any { return map[string]any{"type": t, "description": desc} }
