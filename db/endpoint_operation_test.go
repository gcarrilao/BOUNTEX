package db

import (
	"encoding/json"
	"testing"
)

// Two operations on one URL and method are two endpoint assets; the same
// operation again merges; RecordEndpointSeen counts per owner and actor.
func TestEndpointOperations(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()
	defer d.Exec(`DELETE FROM assets WHERE url LIKE '%optest.example%' OR domain IN ('api.optest.example', 'optest.example')`)

	up := func(op string) int64 {
		id, err := av2.UpsertEndpoint(UpsertEndpointReq{URL: "https://api.optest.example/graphql", Method: "POST", Operation: op, TaskID: 7})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	plain := up("")
	q := up("graphql:query GetUser")
	m := up("graphql:mutation AddFolder")
	if plain == q || q == m || plain == m {
		t.Fatalf("operations share an asset: plain %d, query %d, mutation %d", plain, q, m)
	}
	if again := up("graphql:query GetUser"); again != q {
		t.Fatalf("same operation made a new asset: %d vs %d", again, q)
	}

	for _, r := range []struct {
		owner, actor string
		status       int
	}{
		{"task:7", "attacker", 401}, {"task:7", "attacker", 200}, {"task:7", "victim", 200}, {"program:3", "victim", 200},
	} {
		if err := av2.RecordEndpointSeen(m, r.owner, r.actor, r.status, 1700000000); err != nil {
			t.Fatal(err)
		}
	}
	var raw string
	if err := d.QueryRow(`SELECT extra::text FROM assets WHERE id=$1`, m).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var extra struct {
		Observed bool                                `json:"observed"`
		Seen     map[string]map[string]OperationSeen `json:"seen"`
	}
	if err := json.Unmarshal([]byte(raw), &extra); err != nil {
		t.Fatal(err)
	}
	att := extra.Seen["task:7"]["attacker"]
	if !extra.Observed || att.N != 2 || att.OK != 1 || att.Status != 200 {
		t.Fatalf("attacker record = %+v (observed %v), raw %s", att, extra.Observed, raw)
	}
	if extra.Seen["task:7"]["victim"].N != 1 || extra.Seen["program:3"]["victim"].OK != 1 {
		t.Fatalf("seen = %s", raw)
	}

	if n, err := av2.EndpointOperationValues("https://api.optest.example/graphql", "post", "action"); err != nil || n != 0 {
		t.Fatalf("param values = %d, %v", n, err)
	}
	up("param:action=list")
	if n, err := av2.EndpointOperationValues("https://api.optest.example/graphql", "POST", "action"); err != nil || n != 1 {
		t.Fatalf("param values = %d, %v", n, err)
	}
}
