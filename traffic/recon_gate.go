package traffic

import (
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// reconMaxBody bounds a recon POST: GraphQL queries are small, and a body over
// go-mitmproxy's stream threshold would skip the Request hook that checks it.
const reconMaxBody = 1 << 20

// reconHeaders enforces X-Bountex-Mode: recon before the body is read: reads
// (GET/HEAD/OPTIONS) pass, a POST waits for reconBody to see its body, anything
// else is refused. Recon is the non-intrusive mode of recon playbooks: the code
// guarantees it cannot change state, whatever the tool or template does.
func (s *sink) reconHeaders(f *mproxy.Flow) {
	mode := strings.TrimSpace(f.Request.Header.Get(ModeMarker))
	if mode == "" {
		return
	}
	if !strings.EqualFold(mode, "recon") {
		f.Request.Header.Del(ModeMarker)
		f.Response = controlResponse("recon-gate", "Unknown "+ModeMarker+" value "+mode+"; the only mode is recon.")
		return
	}
	if f.Request.Header.Get(IdentityMarker) != "" && endsSession(f.Request.URL) {
		f.Request.Header.Del(ModeMarker)
		f.Response = reconRefused("a logout/sign-out URL sent with an identity (it would end the recorded session)")
		return
	}
	switch f.Request.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		f.Request.Header.Del(ModeMarker)
		if q := f.Request.URL.Query().Get("query"); q != "" && graphQLWrites(q) {
			f.Response = reconRefused("a GraphQL mutation or subscription in the query string")
		}
	case http.MethodPost:
		// Keep the marker for reconBody, unless the body cannot reach it.
		if n := requestLength(f.Request); n < 0 || n > reconMaxBody {
			f.Request.Header.Del(ModeMarker)
			f.Response = reconRefused("a POST without a known body size of at most 1 MiB")
		}
	default:
		f.Request.Header.Del(ModeMarker)
		f.Response = reconRefused("method " + f.Request.Method)
	}
}

// reconBody lets a recon POST through only when it is a read-only GraphQL
// request (queries only, no persisted-query hash whose operation is unknown).
// It reports whether it refused the request.
func (s *sink) reconBody(f *mproxy.Flow) bool {
	if f.Request.Header.Get(ModeMarker) == "" {
		return false
	}
	f.Request.Header.Del(ModeMarker)
	if f.Request.Method != http.MethodPost {
		return false
	}
	if why := graphQLReadOnly(f.Request.Header.Get("Content-Type"), f.Request.Body); why != "" {
		f.Response = reconRefused(why)
		return true
	}
	return false
}

// requestLength is the declared body size (-1 when unknown, e.g. chunked).
func requestLength(r *mproxy.Request) int64 {
	if raw := r.Raw(); raw != nil {
		return raw.ContentLength
	}
	n, err := strconv.ParseInt(r.Header.Get("Content-Length"), 10, 64)
	if err != nil {
		return -1
	}
	return n
}

func reconRefused(what string) *mproxy.Response {
	return controlResponse("recon-gate", "Recon mode ("+ModeMarker+": recon) is read-only and this request was not sent: "+what+
		". Recon allows GET/HEAD/OPTIONS and GraphQL queries; drop the header for a request that is meant to change state.")
}

// graphQLReadOnly returns "" when body is a GraphQL request made only of
// queries, else why it is refused.
func graphQLReadOnly(contentType string, body []byte) string {
	ct, _, _ := mime.ParseMediaType(contentType)
	var queries []string
	switch {
	case ct == "application/graphql":
		queries = []string{string(body)}
	case ct == "application/x-www-form-urlencoded":
		v, err := url.ParseQuery(string(body))
		if err != nil || v.Get("query") == "" {
			return "a form POST that is not a GraphQL query"
		}
		queries = []string{v.Get("query")}
	case ct == "application/json" || strings.HasSuffix(ct, "+json"):
		type gqlReq struct {
			Query      *string         `json:"query"`
			Extensions json.RawMessage `json:"extensions"`
		}
		var many []gqlReq
		if err := json.Unmarshal(body, &many); err != nil {
			var one gqlReq
			if err := json.Unmarshal(body, &one); err != nil {
				return "a JSON POST that is not a GraphQL request"
			}
			many = []gqlReq{one}
		}
		for _, r := range many {
			if r.Query == nil || strings.TrimSpace(*r.Query) == "" {
				if len(r.Extensions) > 0 {
					return "a persisted GraphQL query (hash only: its operation cannot be checked)"
				}
				return "a JSON POST that is not a GraphQL request"
			}
			queries = append(queries, *r.Query)
		}
	default:
		return "a POST that is not a GraphQL query (content type " + contentType + ")"
	}
	for _, q := range queries {
		if graphQLWrites(q) {
			return "a GraphQL mutation or subscription"
		}
	}
	return ""
}

// graphQLWrites reports whether a GraphQL document defines a mutation or a
// subscription. It scans the top level only (outside braces, parentheses and
// brackets), skipping strings and comments, where the only words are
// definition keywords, names, "on" and directives.
func graphQLWrites(doc string) bool {
	depth := 0
	for i := 0; i < len(doc); {
		c := doc[i]
		switch {
		case c == '#':
			for i < len(doc) && doc[i] != '\n' {
				i++
			}
		case strings.HasPrefix(doc[i:], `"""`):
			end := strings.Index(doc[i+3:], `"""`)
			if end < 0 {
				return false
			}
			i += 3 + end + 3
		case c == '"':
			i++
			for i < len(doc) && doc[i] != '"' {
				if doc[i] == '\\' {
					i++
				}
				i++
			}
			i++
		case c == '{' || c == '(' || c == '[':
			depth++
			i++
		case c == '}' || c == ')' || c == ']':
			depth--
			i++
		case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			j := i
			for j < len(doc) && (doc[j] == '_' || doc[j] >= 'a' && doc[j] <= 'z' || doc[j] >= 'A' && doc[j] <= 'Z' || doc[j] >= '0' && doc[j] <= '9') {
				j++
			}
			if depth == 0 && (doc[i:j] == "mutation" || doc[i:j] == "subscription") {
				return true
			}
			i = j
		default:
			i++
		}
	}
	return false
}

// endsSession reports whether u looks like a logout endpoint. An authenticated
// scan that requests it invalidates the identity's recorded session.
func endsSession(u *url.URL) bool {
	p := strings.ToLower(u.Path)
	for _, w := range []string{"logout", "log-out", "log_out", "signout", "sign-out", "sign_out", "logoff", "endsession", "end_session"} {
		if strings.Contains(p, w) {
			return true
		}
	}
	return false
}
