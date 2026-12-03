package traffic

// delete_gate.go — DELETE from a sandboxed worker goes through only when it
// targets something the same task created; any other DELETE waits for the
// operator.
//
// The recording proxy sees every request a task's workers send (chain.go), so
// it remembers the ids each task's successful creates returned (POST, or PUT
// answered 201): the Location header and the resource's own id fields in the
// JSON body. A DELETE whose path or query names one of those ids deletes the
// task's own test data and is let through at once. Anything else is held and
// put to the operator as an approval (SetDeleteGate); a denial or timeout
// answers 403 without reaching the target.

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"unicode"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// DeleteAsk puts a DELETE to the operator and reports whether it may go.
type DeleteAsk func(ctx context.Context, taskID, rawURL, reason string) bool

// SetDeleteGate installs (or clears, with nil) the approval used for a DELETE
// a task did not earn by creating its target.
func (t *Traffic) SetDeleteGate(ask DeleteAsk) {
	if ask == nil {
		t.deleteAsk.Store(nil)
		return
	}
	t.deleteAsk.Store(&ask)
}

const ownedPerTask = 5000

type ownedSet struct {
	mu    sync.Mutex
	ids   map[string]bool
	order []string
}

func (o *ownedSet) add(id string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ids[id] {
		return
	}
	o.ids[id] = true
	o.order = append(o.order, id)
	if len(o.order) > ownedPerTask {
		delete(o.ids, o.order[0])
		o.order = o.order[1:]
	}
}

func (o *ownedSet) has(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.ids[id]
}

func (t *Traffic) ownedFor(task string) *ownedSet {
	v, _ := t.owned.LoadOrStore(task, &ownedSet{ids: map[string]bool{}})
	return v.(*ownedSet)
}

// noteCreated remembers the ids a task's successful create returned.
func (t *Traffic) noteCreated(f *mproxy.Flow) {
	if f.Request == nil || f.Response == nil || f.Request.URL == nil {
		return
	}
	task := t.flowTask(f)
	if task == "" {
		return
	}
	st := f.Response.StatusCode
	switch {
	case f.Request.Method == http.MethodPost && st >= 200 && st < 300:
	case f.Request.Method == http.MethodPut && st == http.StatusCreated:
	default:
		return
	}
	ids := createdIDs(f.Request.URL.Path, f.Response.Header, f.Response.Body)
	if len(ids) == 0 {
		return
	}
	set := t.ownedFor(task)
	for _, id := range ids {
		set.add(id)
	}
}

// createdIDs extracts the created resource's ids from a create response.
func createdIDs(reqPath string, h http.Header, body []byte) []string {
	var ids []string
	if loc := h.Get("Location"); loc != "" {
		if u, err := url.Parse(loc); err == nil {
			ids = append(ids, idSegments(u.Path)...)
		}
	}
	if dec, ok := decodeBody(h, body, maxIndexBody); ok {
		body = dec
	}
	var doc any
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	if len(body) == 0 || d.Decode(&doc) != nil {
		return ids
	}
	ids = append(ids, jsonIDs(doc, strings.ToLower(reqPath), 0)...)
	return ids
}

// wrapperKeys are envelopes whose object is the created resource itself.
var wrapperKeys = map[string]bool{"data": true, "result": true, "item": true, "resource": true, "object": true, "created": true}

// jsonIDs collects the resource's own id fields: id/uuid/_id/guid, and
// <name>_id / <name>Id only when <name> is the collection the request created
// in (POST /user/videos: "video_id" counts, "user_id" does not). Nested objects other than
// envelopes describe other resources and are skipped.
func jsonIDs(v any, reqPath string, depth int) []string {
	m, ok := v.(map[string]any)
	if !ok || depth > 2 {
		return nil
	}
	var out []string
	for k, val := range m {
		if wrapperKeys[strings.ToLower(k)] {
			out = append(out, jsonIDs(val, reqPath, depth+1)...)
			continue
		}
		if !ownIDKey(k, reqPath) {
			continue
		}
		switch x := val.(type) {
		case string:
			if s := strings.TrimSpace(x); s != "" && len(s) <= 128 {
				out = append(out, s)
			}
		case json.Number:
			out = append(out, x.String())
		}
	}
	return out
}

func ownIDKey(k, reqPath string) bool {
	lk := strings.ToLower(k)
	switch lk {
	case "id", "uuid", "_id", "guid":
		return true
	}
	var name string
	switch {
	case strings.HasSuffix(lk, "_id"):
		name = strings.TrimSuffix(lk, "_id")
	case strings.HasSuffix(k, "Id"):
		name = strings.ToLower(strings.TrimSuffix(k, "Id"))
	case strings.HasSuffix(lk, "_uuid"):
		name = strings.TrimSuffix(lk, "_uuid")
	default:
		return false
	}
	coll := collection(reqPath)
	return name != "" && (coll == name || coll == name+"s" || coll == name+"es")
}

// collection is the last route word of a create path ("/api/v2/user/videos"
// → "videos"), skipping id-like segments.
func collection(p string) string {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if segs[i] != "" && !idLike.MatchString(segs[i]) {
			return strings.ToLower(segs[i])
		}
	}
	return ""
}

var idLike = regexp.MustCompile(`\d|^[0-9a-fA-F-]{16,}$`)

// idSegments are the path segments that look like ids (they hold a digit, or
// are long hex/uuid strings), not route words.
func idSegments(p string) []string {
	var out []string
	for _, seg := range strings.Split(p, "/") {
		if s, err := url.PathUnescape(seg); err == nil {
			seg = s
		}
		if seg != "" && len(seg) <= 128 && idLike.MatchString(seg) && !strings.ContainsFunc(seg, unicode.IsSpace) {
			out = append(out, seg)
		}
	}
	return out
}

// ownsDeleteTarget reports the owned id a DELETE names, if any.
func (t *Traffic) ownsDeleteTarget(task string, u *url.URL) (string, bool) {
	set := t.ownedFor(task)
	for _, seg := range strings.Split(u.Path, "/") {
		if s, err := url.PathUnescape(seg); err == nil {
			seg = s
		}
		if seg != "" && set.has(seg) {
			return seg, true
		}
	}
	for _, vs := range u.Query() {
		for _, v := range vs {
			if v != "" && set.has(v) {
				return v, true
			}
		}
	}
	return "", false
}

// deleteGate runs in Requestheaders for attributed requests.
func (s *sink) deleteGate(f *mproxy.Flow) {
	if s.t == nil || f.Request.Method != http.MethodDelete || f.Request.URL == nil {
		return
	}
	task := s.t.flowTask(f)
	if task == "" {
		return
	}
	if id, ok := s.t.ownsDeleteTarget(task, f.Request.URL); ok {
		slog.Info("[traffic] DELETE of a resource this task created: allowed", "task", task, "id", id, "url", f.Request.URL.String())
		return
	}
	p := s.t.deleteAsk.Load()
	reason := "DELETE on a resource this task did not create in this session"
	if p != nil {
		ctx := context.Background()
		if raw := f.Request.Raw(); raw != nil {
			ctx = raw.Context()
		}
		if (*p)(ctx, task, f.Request.URL.String(), reason) {
			return
		}
	}
	f.Response = &mproxy.Response{
		StatusCode: http.StatusForbidden,
		Header:     http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "X-Bountex-Control": {"delete-gate"}},
		Body: []byte("[BOUNTEX platform control, not target defense] This DELETE was not sent: " + reason +
			", and the operator did not approve it. DELETE goes through automatically only for resources this task created " +
			"(their id came back from its own POST). Create a throwaway resource and delete that, or report the finding without deleting.\n"),
	}
}
