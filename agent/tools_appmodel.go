package agent

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/appmodel"
	actool "github.com/Autumn-27/norma/tool"
)

// authzCandidates mines the captured traffic for endpoints worth an access-control
// sweep (P4): id-bearing resources (IDOR/BOLA) and mutating endpoints (BFLA),
// grouped by method + path-template, each with a representative captured request
// (sample_seq) to feed authz_matrix{from_seq}. It turns "run authz on everything"
// into a ranked shortlist.
func (t *ToolSet) authzCandidates() actool.CoreTool {
	schema := obj(map[string]any{
		"host":  str("optional host to scope the candidates to (e.g. api.example.com); empty = all captured hosts"),
		"limit": intp("max candidates to return (default 20, max 100)"),
	})
	return t.readExpTool("authz_candidates", "Rank captured endpoints worth testing for broken access control (id-bearing / mutating), each with a representative captured request (sample_seq) to feed authz_matrix{from_seq}.", schema,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				Host  string `json:"host"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if t.idTraffic == nil {
				return actool.Errorf("authz_candidates needs traffic capture, which is off for this task"), nil
			}
			metas, err := t.idTraffic.Search(in.Host, 0, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			views := make([]appmodel.ExchangeView, 0, len(metas))
			for _, m := range metas {
				views = append(views, appmodel.ExchangeView{
					ID: m.ID, Method: m.Method, URLTemplate: m.URLTemplate,
					Status: m.Status, Path: m.Path, ContentType: m.ContentType,
				})
			}
			cands := appmodel.Candidates(views)
			limit := in.Limit
			if limit <= 0 || limit > 100 {
				limit = 20
			}
			if len(cands) > limit {
				cands = cands[:limit]
			}
			return jsonResult(map[string]any{
				"host":       in.Host,
				"scanned":    len(metas),
				"candidates": cands,
			})
		})
}
