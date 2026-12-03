// Package authz measures how a request behaves when replayed as different
// identities (P3, see specs/P3-authz-matrix.md). It is a measuring instrument,
// not a judge: it reports, per identity, how the response differs from the
// baseline (owner) response — status, size, similarity, a JSON field diff, and
// which caller-supplied markers appear — and never decides whether that is a
// vulnerability.
//
// The worker that designed the test knows what success means (which object is
// whose, which field proves access, what a soft denial looks like), so it reads
// these observations and decides; an independent retester then confirms. The
// only judgement-shaped input is Expect, and it comes from that worker: the
// engine applies the worker's own markers mechanically, so a sweep over many
// endpoints stays cheap without the engine inventing a rule of its own.
package authz

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Probe is one measured response: the request replayed as one identity.
type Probe struct {
	Identity    string
	Status      int
	ContentType string
	Body        string
	Truncated   bool
	ExchangeID  string // capture id of exactly this send ("" when not recorded)
	Err         string // transport/scope error; the probe carries no response
}

// Expect is the worker's own detection criteria for this test.
type Expect struct {
	// OwnerMarkers are values that belong to the baseline's object (its id,
	// email, a canary planted in it). One showing up in another identity's
	// response is the strongest sign that identity reached the owner's data.
	OwnerMarkers []string `json:"owner_markers,omitempty"`
	// DenyMarkers are values that mean "denied" even on a 2xx
	// (e.g. "not authorized", "\"success\":false").
	DenyMarkers []string `json:"deny_markers,omitempty"`
}

// Observation is how one identity's probe compares with the baseline probe.
// Every field is a measurement; none is a verdict.
type Observation struct {
	Identity    string `json:"identity"`
	Status      int    `json:"status,omitempty"`
	Len         int    `json:"len"`
	ContentType string `json:"content_type,omitempty"`
	ExchangeID  string `json:"exchange_id,omitempty"`
	Truncated   bool   `json:"truncated,omitempty"`
	Err         string `json:"error,omitempty"`

	SameStatus bool `json:"same_status"`
	// SameBody is byte equality with the baseline body.
	SameBody bool `json:"same_body"`
	// Similarity to the baseline body in [0,1]: over flattened JSON leaves
	// (path=value) when both bodies are JSON, otherwise over word tokens.
	Similarity float64 `json:"similarity"`

	OwnerMarkersFound []string `json:"owner_markers_found,omitempty"`
	DenyMarkersFound  []string `json:"deny_markers_found,omitempty"`

	// Diff lists JSON leaf differences versus the baseline (both bodies JSON).
	Diff *JSONDiff `json:"diff,omitempty"`
	// Excerpt is the head of the body, so the worker can read a soft denial or
	// an error page without fetching the exchange.
	Excerpt string `json:"excerpt,omitempty"`
}

// JSONDiff is a capped list of leaf-level differences between two JSON bodies.
type JSONDiff struct {
	OnlyInBaseline []string      `json:"only_in_baseline,omitempty"` // leaf paths missing here
	OnlyHere       []string      `json:"only_here,omitempty"`        // leaf paths absent from the baseline
	Changed        []ValueChange `json:"changed,omitempty"`          // same path, different value
	SameLeaves     int           `json:"same_leaves"`
	Capped         bool          `json:"capped,omitempty"` // lists were cut at maxDiffItems
}

// ValueChange is one leaf whose value differs from the baseline.
type ValueChange struct {
	Path     string `json:"path"`
	Baseline string `json:"baseline"`
	Here     string `json:"here"`
}

const (
	maxDiffItems  = 25
	maxValueChars = 80
	excerptChars  = 300
)

// Observe measures p against the baseline probe. Deterministic; no judgement.
func Observe(baseline, p Probe, exp Expect) Observation {
	o := Observation{
		Identity:    p.Identity,
		Status:      p.Status,
		Len:         len(p.Body),
		ContentType: p.ContentType,
		ExchangeID:  p.ExchangeID,
		Truncated:   p.Truncated,
		Err:         p.Err,
	}
	if p.Err != "" {
		return o
	}
	o.Excerpt = clip(p.Body, excerptChars)
	o.OwnerMarkersFound = markersIn(p.Body, exp.OwnerMarkers)
	o.DenyMarkersFound = markersIn(p.Body, exp.DenyMarkers)
	if baseline.Err != "" {
		return o
	}
	o.SameStatus = p.Status == baseline.Status
	o.SameBody = p.Body == baseline.Body

	bj, bok := flattenJSON(baseline.Body)
	pj, pok := flattenJSON(p.Body)
	if bok && pok {
		o.Diff, o.Similarity = diffLeaves(bj, pj)
	} else {
		o.Similarity = tokenJaccard(baseline.Body, p.Body)
	}
	if o.SameBody {
		o.Similarity = 1
	}
	return o
}

// BaselineView is the baseline probe as reported to the worker (no diff).
func BaselineView(b Probe, exp Expect) Observation {
	o := Observe(Probe{}, b, exp)
	o.SameStatus, o.SameBody, o.Similarity, o.Diff = true, true, 1, nil
	return o
}

func markersIn(body string, markers []string) []string {
	var found []string
	for _, m := range markers {
		if m = strings.TrimSpace(m); m != "" && strings.Contains(body, m) {
			found = append(found, m)
		}
	}
	return found
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// flattenJSON maps every leaf of a JSON document to its value's compact text,
// keyed by path ("data.items[0].id"). ok is false when body is not JSON.
func flattenJSON(body string) (map[string]string, bool) {
	body = strings.TrimSpace(body)
	if body == "" || (body[0] != '{' && body[0] != '[') {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	out := map[string]string{}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch t := v.(type) {
		case map[string]any:
			if len(t) == 0 {
				out[path] = "{}"
			}
			for k, c := range t {
				p := k
				if path != "" {
					p = path + "." + k
				}
				walk(p, c)
			}
		case []any:
			if len(t) == 0 {
				out[path] = "[]"
			}
			for i, c := range t {
				walk(path+"["+strconv.Itoa(i)+"]", c)
			}
		case nil:
			out[path] = "null"
		case string:
			out[path] = strconv.Quote(t)
		default:
			b, _ := json.Marshal(t)
			out[path] = string(b)
		}
	}
	walk("", v)
	return out, true
}

// diffLeaves compares two flattened JSON documents and returns the capped diff
// and the Jaccard similarity of their path=value pairs.
func diffLeaves(base, here map[string]string) (*JSONDiff, float64) {
	d := &JSONDiff{}
	paths := make([]string, 0, len(base)+len(here))
	seen := map[string]bool{}
	for p := range base {
		paths, seen[p] = append(paths, p), true
	}
	for p := range here {
		if !seen[p] {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	union := 0
	for _, p := range paths {
		bv, inB := base[p]
		hv, inH := here[p]
		union++
		switch {
		case inB && inH && bv == hv:
			d.SameLeaves++
		case inB && inH:
			d.Changed = appendCapped(d, d.Changed, ValueChange{Path: p, Baseline: clip(bv, maxValueChars), Here: clip(hv, maxValueChars)})
		case inB:
			d.OnlyInBaseline = appendCapped(d, d.OnlyInBaseline, p)
		default:
			d.OnlyHere = appendCapped(d, d.OnlyHere, p)
		}
	}
	if union == 0 {
		return d, 1
	}
	return d, round2(float64(d.SameLeaves) / float64(union))
}

func appendCapped[T any](d *JSONDiff, s []T, v T) []T {
	if len(s) >= maxDiffItems {
		d.Capped = true
		return s
	}
	return append(s, v)
}

// tokenJaccard is the Jaccard similarity of the word-token sets of a and b.
func tokenJaccard(a, b string) float64 {
	ta, tb := tokens(a), tokens(b)
	if len(ta) == 0 && len(tb) == 0 {
		return 1
	}
	inter := 0
	for t := range ta {
		if tb[t] {
			inter++
		}
	}
	union := len(ta) + len(tb) - inter
	return round2(float64(inter) / float64(union))
}

func tokens(s string) map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '-' }) {
		out[strings.ToLower(f)] = true
	}
	return out
}

func round2(f float64) float64 { return float64(int(f*100+0.5)) / 100 }
