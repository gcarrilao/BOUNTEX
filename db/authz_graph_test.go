package db

import "testing"

// authzTestCompany creates a throwaway company and returns its id, cleaning it up.
func authzTestCompany(t *testing.T, d *DB) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES ($1,$2) RETURNING id`,
		"authz-test", "authz-test-"+t.Name()).Scan(&id); err != nil {
		t.Fatalf("create company: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, id) })
	return id
}

func TestAuthzObjectGraph(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	az := d.Authz()
	cid := authzTestCompany(t, d)

	// Object + endpoint + two owners (alice, bob).
	objID, err := az.UpsertObject(AuthzObject{CompanyID: cid, ObjectType: "Order", IDStyle: "numeric", Confidence: "observed", Source: "worker"})
	if err != nil {
		t.Fatalf("upsert object: %v", err)
	}
	epID, err := az.UpsertEndpoint(AuthzEndpoint{CompanyID: cid, ObjectID: objID, Method: "get", PathTemplate: "/api/orders/{id}", Operation: "read", Confidence: "observed"})
	if err != nil {
		t.Fatalf("upsert endpoint: %v", err)
	}
	if _, err := az.RecordOwnership(AuthzOwnership{CompanyID: cid, ObjectID: objID, IdentityName: "alice", ObjectRef: "1001", Confidence: "observed"}); err != nil {
		t.Fatalf("ownership alice: %v", err)
	}
	if _, err := az.RecordOwnership(AuthzOwnership{CompanyID: cid, ObjectID: objID, IdentityName: "bob", ObjectRef: "2002", Confidence: "observed"}); err != nil {
		t.Fatalf("ownership bob: %v", err)
	}

	// Two cross-identity cells (alice->bob/2002, bob->alice/1001), both fireable.
	cells, err := az.UntestedCells(cid, 50)
	if err != nil {
		t.Fatalf("untested cells: %v", err)
	}
	if len(cells) != 2 {
		t.Fatalf("want 2 untested cells, got %d: %+v", len(cells), cells)
	}
	for _, c := range cells {
		if !c.Fireable {
			t.Fatalf("cell should be fireable (observed endpoint + ownership): %+v", c)
		}
		if c.Actor == c.Target {
			t.Fatalf("actor and target must differ: %+v", c)
		}
	}

	// Record one cell -> one remains untested.
	if err := az.RecordCell(AuthzCell{CompanyID: cid, EndpointID: epID, ActorIdentity: "alice", TargetRef: "2002", TargetIdentity: "bob", Outcome: "blocked"}); err != nil {
		t.Fatalf("record cell: %v", err)
	}
	cells, err = az.UntestedCells(cid, 50)
	if err != nil {
		t.Fatalf("untested cells 2: %v", err)
	}
	if len(cells) != 1 || cells[0].Actor != "bob" || cells[0].TargetRef != "1001" {
		t.Fatalf("want 1 remaining (bob->1001), got %d: %+v", len(cells), cells)
	}

	// Summary reflects the state.
	g, err := az.Summary(cid)
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if g.Objects != 1 || g.Endpoints != 1 || g.Ownerships != 2 || g.CellsTested != 1 || g.CellsExposed != 0 {
		t.Fatalf("unexpected summary: %+v", g)
	}

	// Confidence is a one-way ratchet: an inferred re-upsert keeps observed.
	if _, err := az.UpsertObject(AuthzObject{CompanyID: cid, ObjectType: "order", Confidence: "inferred", Source: "planner"}); err != nil {
		t.Fatalf("re-upsert object: %v", err)
	}
	objs, err := az.Objects(cid)
	if err != nil {
		t.Fatalf("objects: %v", err)
	}
	if len(objs) != 1 || objs[0].Confidence != "observed" {
		t.Fatalf("confidence must ratchet to observed, got %+v", objs)
	}

	// Ownership re-record is idempotent (no duplicate exemplar).
	if _, err := az.RecordOwnership(AuthzOwnership{CompanyID: cid, ObjectID: objID, IdentityName: "alice", ObjectRef: "1001", Confidence: "observed"}); err != nil {
		t.Fatalf("re-record ownership: %v", err)
	}
	owns, err := az.Ownerships(cid)
	if err != nil {
		t.Fatalf("ownerships: %v", err)
	}
	if len(owns) != 2 {
		t.Fatalf("want 2 ownerships after idempotent re-record, got %d", len(owns))
	}
}

func TestAuthzCellOutcomeValidation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	az := d.Authz()
	cid := authzTestCompany(t, d)
	objID, err := az.UpsertObject(AuthzObject{CompanyID: cid, ObjectType: "address"})
	if err != nil {
		t.Fatalf("upsert object: %v", err)
	}
	epID, err := az.UpsertEndpoint(AuthzEndpoint{CompanyID: cid, ObjectID: objID, Method: "POST", PathTemplate: "/api/addresses/{id}", Operation: "write"})
	if err != nil {
		t.Fatalf("upsert endpoint: %v", err)
	}
	if err := az.RecordCell(AuthzCell{CompanyID: cid, EndpointID: epID, ActorIdentity: "x", TargetRef: "9", Outcome: "bogus"}); err == nil {
		t.Fatal("expected outcome validation error")
	}
	if err := az.RecordCell(AuthzCell{CompanyID: cid, EndpointID: 999999, ActorIdentity: "x", TargetRef: "9", Outcome: "exposed"}); err == nil {
		t.Fatal("expected missing-endpoint error")
	}
}
