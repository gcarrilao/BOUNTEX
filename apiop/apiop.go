// Package apiop names the operation a request calls on an endpoint whose path
// does not say it: GraphQL (one /graphql, many queries and mutations), JSON-RPC
// ("method"), SOAP (SOAPAction or the first element of the Body) and
// dispatchers that pick the handler from a parameter (?action=, cmd=, op=…).
//
// It is deterministic and reads only the request: an operation is what the
// client asked for, whatever the server answered.
package apiop

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Kinds of operation.
const (
	KindGraphQL = "graphql"
	KindJSONRPC = "jsonrpc"
	KindSOAP    = "soap"
	KindParam   = "param"
)

// Op is one operation a request calls.
type Op struct {
	Kind string `json:"kind"`
	// Name is the asset key: "graphql:mutation AddFolder", "graphql:query {me}",
	// "graphql:persisted GetUser", "jsonrpc:user.get", "soap:GetQuote",
	// "param:action=delete".
	Name string `json:"name"`
	// Type is query/mutation/subscription/persisted for GraphQL, else "".
	Type string `json:"type,omitempty"`
	// Fields are the root fields a GraphQL operation selects.
	Fields []string `json:"fields,omitempty"`
	// Candidate marks a param op: only a real dispatcher when the same
	// endpoint is seen with two or more values of the parameter (the caller
	// keeps that count), else it is an ordinary parameter.
	Candidate bool `json:"candidate,omitempty"`
	// Param is the dispatcher parameter name (param ops).
	Param string `json:"param,omitempty"`
	// Params are the operation's inputs, in the shape endpoint assets keep
	// (location, name, type): GraphQL variables (with their declared type) and
	// root fields, JSON-RPC params, the other parameters of a dispatcher call.
	Params []map[string]any `json:"params,omitempty"`
}

func param(location, name, typ string) map[string]any {
	p := map[string]any{"location": location, "name": name}
	if typ != "" {
		p["type"] = typ
	}
	return p
}

// maxBody is the most of a body Extract reads.
const maxBody = 1 << 20

// dispatchParams are parameter names that commonly select the handler.
var dispatchParams = map[string]bool{
	"action": true, "method": true, "op": true, "operation": true, "cmd": true,
	"command": true, "fn": true, "func": true, "function": true, "call": true,
	"rpc": true, "task": true, "do": true, "act": true, "module": true,
}

var dispatchValueRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:/-]{0,63}$`)

// Extract returns the operations of one request, deduplicated, in order.
func Extract(method string, u *url.URL, header http.Header, body []byte) []Op {
	if len(body) > maxBody {
		body = body[:maxBody]
	}
	ct, params, _ := mime.ParseMediaType(header.Get("Content-Type"))
	var ops []Op
	add := func(o Op) {
		for _, p := range ops {
			if p.Name == o.Name {
				return
			}
		}
		ops = append(ops, o)
	}

	// GraphQL over GET (?query=) or a form body.
	if u != nil {
		if q := u.Query().Get("query"); looksGraphQL(q) {
			for _, o := range graphQLOps(q, u.Query().Get("operationName")) {
				add(o)
			}
		}
	}
	trimmed := bytes.TrimSpace(body)
	switch {
	case ct == "application/graphql":
		for _, o := range graphQLOps(string(body), "") {
			add(o)
		}
	case len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '['):
		for _, o := range jsonOps(trimmed) {
			add(o)
		}
	case ct == "application/x-www-form-urlencoded":
		if v, err := url.ParseQuery(string(body)); err == nil {
			if q := v.Get("query"); looksGraphQL(q) {
				for _, o := range graphQLOps(q, v.Get("operationName")) {
					add(o)
				}
			}
			for _, o := range paramOps(v, "body") {
				add(o)
			}
		}
	}

	// SOAP: the SOAPAction header (1.1), the action media parameter (1.2), or
	// the first element inside the envelope's Body.
	if a := strings.Trim(strings.TrimSpace(header.Get("SOAPAction")), `"`); a != "" {
		add(Op{Kind: KindSOAP, Name: "soap:" + soapActionName(a)})
	} else if a := strings.Trim(params["action"], `"`); a != "" && strings.Contains(ct, "soap") {
		add(Op{Kind: KindSOAP, Name: "soap:" + soapActionName(a)})
	} else if strings.Contains(ct, "xml") || bytes.HasPrefix(trimmed, []byte("<")) {
		if n := soapBodyElement(trimmed); n != "" {
			add(Op{Kind: KindSOAP, Name: "soap:" + n})
		}
	}

	if u != nil {
		for _, o := range paramOps(u.Query(), "query") {
			add(o)
		}
	}
	return ops
}

// looksGraphQL is a cheap check that a ?query= value is a GraphQL document and
// not an ordinary search parameter.
func looksGraphQL(q string) bool {
	q = strings.TrimSpace(q)
	if !strings.Contains(q, "{") {
		return false
	}
	if strings.HasPrefix(q, "{") {
		return true
	}
	for _, k := range []string{"query", "mutation", "subscription", "fragment"} {
		if strings.HasPrefix(q, k) {
			return true
		}
	}
	return false
}

// jsonOps reads a JSON body: a GraphQL request (or a batch of them), a
// persisted GraphQL query, or a JSON-RPC call (or batch).
func jsonOps(body []byte) []Op {
	type req struct {
		Query         *string         `json:"query"`
		OperationName string          `json:"operationName"`
		Extensions    json.RawMessage `json:"extensions"`
		JSONRPC       json.RawMessage `json:"jsonrpc"`
		Method        json.RawMessage `json:"method"`
		Params        json.RawMessage `json:"params"`
		ID            json.RawMessage `json:"id"`
	}
	var many []req
	if err := json.Unmarshal(body, &many); err != nil {
		var one req
		if err := json.Unmarshal(body, &one); err != nil {
			return nil
		}
		many = []req{one}
	}
	var out []Op
	for _, r := range many {
		switch {
		case r.Query != nil && strings.TrimSpace(*r.Query) != "":
			out = append(out, graphQLOps(*r.Query, r.OperationName)...)
		case len(r.Extensions) > 0 && bytes.Contains(r.Extensions, []byte("persistedQuery")):
			var ext struct {
				PQ struct {
					Hash string `json:"sha256Hash"`
				} `json:"persistedQuery"`
			}
			_ = json.Unmarshal(r.Extensions, &ext)
			name := r.OperationName
			if name == "" {
				name = ext.PQ.Hash
				if len(name) > 16 {
					name = name[:16]
				}
			}
			if name != "" {
				out = append(out, Op{Kind: KindGraphQL, Type: "persisted", Name: "graphql:persisted " + name})
			}
		default:
			var m string
			if json.Unmarshal(r.Method, &m) != nil || strings.TrimSpace(m) == "" {
				continue
			}
			if len(r.JSONRPC) > 0 || (len(r.Params) > 0 && len(r.ID) > 0) {
				out = append(out, Op{Kind: KindJSONRPC, Name: "jsonrpc:" + clip(m, 80), Params: rpcParams(r.Params)})
			}
		}
	}
	return out
}

// paramOps are the dispatcher candidates of a parameter set.
func paramOps(v url.Values, location string) []Op {
	var keys []string
	for k := range v {
		if dispatchParams[strings.ToLower(k)] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var out []Op
	for _, k := range keys {
		val := v.Get(k)
		if !dispatchValueRE.MatchString(val) {
			continue
		}
		var ps []map[string]any
		for other := range v {
			if other != k {
				ps = append(ps, param(location, other, ""))
			}
		}
		sort.Slice(ps, func(i, j int) bool { return ps[i]["name"].(string) < ps[j]["name"].(string) })
		out = append(out, Op{Kind: KindParam, Name: "param:" + k + "=" + val, Candidate: true, Param: k, Params: ps})
	}
	return out
}

// soapActionName keeps the last segment of a SOAPAction URI
// ("http://tempuri.org/IService/GetQuote" -> "GetQuote").
func soapActionName(a string) string {
	a = strings.TrimRight(a, "/")
	if i := strings.LastIndexAny(a, "/#"); i >= 0 && i < len(a)-1 {
		a = a[i+1:]
	}
	return clip(a, 80)
}

// soapBodyElement returns the local name of the first element inside a SOAP
// Envelope's Body, "" when the document is not a SOAP envelope.
func soapBodyElement(doc []byte) string {
	d := xml.NewDecoder(bytes.NewReader(doc))
	d.Strict = false
	inEnvelope, inBody := false, false
	for i := 0; i < 64; i++ {
		tok, err := d.Token()
		if err != nil {
			return ""
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch {
		case !inEnvelope:
			if se.Name.Local != "Envelope" {
				return ""
			}
			inEnvelope = true
		case !inBody:
			if se.Name.Local == "Body" {
				inBody = true
			} else if err := d.Skip(); err != nil {
				return ""
			}
		default:
			return clip(se.Name.Local, 80)
		}
	}
	return ""
}

// rpcParams lists a JSON-RPC call's params: object keys, or positions.
func rpcParams(raw json.RawMessage) []map[string]any {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) == nil {
		var ps []map[string]any
		for k, v := range obj {
			ps = append(ps, param("params", k, jsonType(v)))
		}
		sort.Slice(ps, func(i, j int) bool { return ps[i]["name"].(string) < ps[j]["name"].(string) })
		return ps
	}
	var arr []json.RawMessage
	if json.Unmarshal(raw, &arr) == nil {
		ps := make([]map[string]any, 0, len(arr))
		for i, v := range arr {
			ps = append(ps, param("params", "["+strconv.Itoa(i)+"]", jsonType(v)))
		}
		return ps
	}
	return nil
}

func jsonType(v json.RawMessage) string {
	v = bytes.TrimSpace(v)
	if len(v) == 0 {
		return ""
	}
	switch v[0] {
	case '"':
		return "string"
	case '{':
		return "object"
	case '[':
		return "array"
	case 't', 'f':
		return "boolean"
	case 'n':
		return "null"
	}
	return "number"
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}
