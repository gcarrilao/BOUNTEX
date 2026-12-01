// Package appmodel turns captured traffic into an operation model and ranks the
// endpoints worth testing for broken access control (P4, see specs/P4-appmodel.md).
// It groups exchanges by method + path-template and flags id-bearing resources
// (potential IDOR/BOLA) and mutating endpoints (potential BFLA), returning a
// representative captured request per operation to feed authz_matrix{from_seq}.
// Deterministic and dependency-free (the engine never calls a model).
package appmodel

import (
	"sort"
	"strings"
)

// ExchangeView is the minimal captured-exchange projection the model needs
// (built by the caller from traffic.ExchangeMeta).
type ExchangeView struct {
	ID          string
	Method      string
	URLTemplate string // e.g. "/api/orders/{id}" (placeholders {id}/{uuid}/{hex}/{token})
	Status      int
	Path        string
	ContentType string
}

// Candidate is one operation worth an authz sweep, with a representative seq.
type Candidate struct {
	Method    string `json:"method"`
	Template  string `json:"template"`
	SampleSeq string `json:"sample_seq"` // a captured exchange id to feed authz_matrix{from_seq}
	Status    int    `json:"status"`
	Count     int    `json:"count"`
	HasID     bool   `json:"has_id"`
	Reason    string `json:"reason"`
	Score     int    `json:"score"`
}

func hasIDPlaceholder(tmpl string) bool {
	return strings.Contains(tmpl, "{id}") || strings.Contains(tmpl, "{uuid}") ||
		strings.Contains(tmpl, "{hex}") || strings.Contains(tmpl, "{token}")
}

func isMutating(method string) bool {
	switch strings.ToUpper(method) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

func is2xx(s int) bool { return s >= 200 && s < 300 }

var staticExts = []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".woff", ".woff2", ".ttf", ".ico", ".map"}

func isStatic(v ExchangeView) bool {
	ct := strings.ToLower(v.ContentType)
	if strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "font/") ||
		strings.Contains(ct, "javascript") || strings.Contains(ct, "text/css") {
		return true
	}
	p := strings.ToLower(v.Path)
	for _, ext := range staticExts {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

// Candidates groups the views into operations (method + template) and ranks the
// authz-interesting ones. Static assets and operations with no id and no mutation
// are dropped. Sorted by score desc, then by sample count desc.
func Candidates(views []ExchangeView) []Candidate {
	type agg struct {
		c    Candidate
		best int // best status seen, to prefer a 2xx sample
	}
	ops := map[string]*agg{}
	var order []string
	for _, v := range views {
		if strings.TrimSpace(v.URLTemplate) == "" || isStatic(v) {
			continue
		}
		key := strings.ToUpper(v.Method) + " " + v.URLTemplate
		a, ok := ops[key]
		if !ok {
			a = &agg{c: Candidate{Method: strings.ToUpper(v.Method), Template: v.URLTemplate, HasID: hasIDPlaceholder(v.URLTemplate)}}
			ops[key] = a
			order = append(order, key)
		}
		a.c.Count++
		if a.c.SampleSeq == "" || (!is2xx(a.best) && is2xx(v.Status)) {
			a.c.SampleSeq, a.c.Status, a.best = v.ID, v.Status, v.Status
		}
	}

	var out []Candidate
	for _, key := range order {
		c := ops[key].c
		score := 0
		var reasons []string
		switch {
		case c.HasID && is2xx(c.Status):
			score += 3
			reasons = append(reasons, "id-bearing 2xx (IDOR/BOLA)")
		case c.HasID:
			score++
			reasons = append(reasons, "id-bearing")
		}
		if isMutating(c.Method) {
			score += 2
			reasons = append(reasons, "mutating (BFLA)")
		}
		if score == 0 {
			continue // not authz-interesting
		}
		c.Score = score
		c.Reason = strings.Join(reasons, "; ")
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Count > out[j].Count
	})
	return out
}
