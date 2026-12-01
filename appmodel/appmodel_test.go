package appmodel

import "testing"

func TestCandidates(t *testing.T) {
	views := []ExchangeView{
		{ID: "e1", Method: "GET", URLTemplate: "/api/orders/{id}", Status: 200, Path: "/api/orders/42"},
		{ID: "e1b", Method: "GET", URLTemplate: "/api/orders/{id}", Status: 200, Path: "/api/orders/43"}, // same op
		{ID: "e2", Method: "DELETE", URLTemplate: "/api/orders/{id}", Status: 204, Path: "/api/orders/42"},
		{ID: "e3", Method: "POST", URLTemplate: "/api/orders", Status: 201, Path: "/api/orders"},                                             // mutating, no id
		{ID: "e4", Method: "GET", URLTemplate: "/api/health", Status: 200, Path: "/api/health"},                                              // no id, not mutating → dropped
		{ID: "e5", Method: "GET", URLTemplate: "/static/app.js", Status: 200, Path: "/static/app.js", ContentType: "application/javascript"}, // static → dropped
		{ID: "e6", Method: "GET", URLTemplate: "/logo.png", Status: 200, Path: "/logo.png"},                                                  // static by ext → dropped
	}

	cands := Candidates(views)

	// id-bearing-2xx GET, DELETE (id + mutating), POST (mutating). health/static dropped.
	if len(cands) != 3 {
		t.Fatalf("want 3 candidates, got %d: %+v", len(cands), cands)
	}
	// top should be DELETE /api/orders/{id}: id-bearing 2xx (3) + mutating (2) = 5.
	top := cands[0]
	if top.Method != "DELETE" || top.Template != "/api/orders/{id}" || top.Score != 5 {
		t.Errorf("unexpected top candidate: %+v", top)
	}
	// GET /api/orders/{id}: score 3, prefers a 2xx sample, counts both.
	var getOp *Candidate
	for i := range cands {
		if cands[i].Method == "GET" && cands[i].Template == "/api/orders/{id}" {
			getOp = &cands[i]
		}
	}
	if getOp == nil {
		t.Fatal("GET /api/orders/{id} candidate missing")
	}
	if getOp.Score != 3 || getOp.Count != 2 || !getOp.HasID || getOp.SampleSeq == "" {
		t.Errorf("GET op wrong: %+v", *getOp)
	}
	// none of the dropped ones present
	for _, c := range cands {
		if c.Template == "/api/health" || c.Template == "/static/app.js" || c.Template == "/logo.png" {
			t.Errorf("dropped op leaked: %+v", c)
		}
	}
}

func TestCandidatesStaticByContentType(t *testing.T) {
	views := []ExchangeView{
		{ID: "c1", Method: "GET", URLTemplate: "/assets/{hex}", Status: 200, ContentType: "text/css"},
	}
	if got := Candidates(views); len(got) != 0 {
		t.Errorf("css content-type should be dropped, got %+v", got)
	}
}
