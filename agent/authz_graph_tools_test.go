package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestAuthzGraphTools(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	var cid int64
	if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES('authz-tools', 'authz-tools-'||$1) RETURNING id`, t.Name()).Scan(&cid); err != nil {
		t.Fatalf("create company: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, cid) })

	task, err := d.CreateTaskWithOptions("authz tools", "exercise the authz graph tools", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, company_id, approved_by_operator) VALUES($1,'company',$2,true)`, task.ID, cid); err != nil {
		t.Fatalf("approve company scope: %v", err)
	}

	t.Setenv("ARTEX_AUTHZ_GRAPH_ENABLED", "1")
	ts := d.Exploration(task.ExplorationID)
	as := d.Assets()
	tsx := NewToolSet(ts, "worker-1")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(as, as.Companies())
	ctx := context.Background()

	// record_object: one object, one id-addressed endpoint, two owners.
	in := `{"object_type":"Order","id_param":"orderId","id_style":"numeric","confidence":"observed",
	  "endpoints":[{"method":"GET","path_template":"/api/orders/{id}","operation":"read","confidence":"observed"}],
	  "owns":[{"identity":"alice","object_ref":"1001"},{"identity":"bob","object_ref":"2002"}]}`
	res, err := tsx.recordObject().Call(ctx, json.RawMessage(in), nil)
	if err != nil || res.IsError {
		t.Fatalf("record_object: err=%v res=%q", err, res.Flatten())
	}

	// The overview now implies two fireable cross-identity cells.
	ov := tsx.authzOverview(ctx)
	if ov == nil {
		t.Fatal("authzOverview nil after record_object")
	}
	cells, _ := ov["untested_cells"].([]db.UntestedCell)
	if len(cells) != 2 {
		t.Fatalf("want 2 untested cells, got %+v", ov["untested_cells"])
	}
	for _, c := range cells {
		if !c.Fireable {
			t.Fatalf("cell should be fireable: %+v", c)
		}
	}

	// record_authz_test closes one cell; one remains.
	tin := `{"object_type":"order","method":"GET","path_template":"/api/orders/{id}","actor":"alice","target_ref":"2002","target_identity":"bob","outcome":"blocked"}`
	res, err = tsx.recordAuthzTest().Call(ctx, json.RawMessage(tin), nil)
	if err != nil || res.IsError {
		t.Fatalf("record_authz_test: err=%v res=%q", err, res.Flatten())
	}
	ov = tsx.authzOverview(ctx)
	cells, _ = ov["untested_cells"].([]db.UntestedCell)
	if len(cells) != 1 || cells[0].Actor != "bob" || cells[0].TargetRef != "1001" {
		t.Fatalf("want 1 remaining (bob->1001), got %+v", cells)
	}
	sum, _ := ov["summary"].(db.GraphSummary)
	if sum.Objects != 1 || sum.Endpoints != 1 || sum.Ownerships != 2 || sum.CellsTested != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	// dispatch_authz_tests turns the remaining fireable cell into one intent.
	var disp struct {
		Created []int64 `json:"created_intents"`
		Skipped int     `json:"skipped_already_dispatched"`
	}
	res, err = tsx.dispatchAuthzTests().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("dispatch_authz_tests: err=%v res=%q", err, res.Flatten())
	}
	_ = json.Unmarshal([]byte(res.Flatten()), &disp)
	if len(disp.Created) != 1 {
		t.Fatalf("want 1 created intent, got %+v (%s)", disp, res.Flatten())
	}
	n, err := ts.GetNode(disp.Created[0])
	if err != nil || n == nil {
		t.Fatalf("created intent node: %v", err)
	}
	if n.Priority != 5 { // read operation → priority 5
		t.Fatalf("read intent priority want 5, got %d", n.Priority)
	}
	// A second dispatch skips the already-dispatched endpoint (no frontier flooding).
	res, err = tsx.dispatchAuthzTests().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("second dispatch: err=%v res=%q", err, res.Flatten())
	}
	disp.Created = nil
	_ = json.Unmarshal([]byte(res.Flatten()), &disp)
	if len(disp.Created) != 0 || disp.Skipped != 1 {
		t.Fatalf("second dispatch should skip the live endpoint, got %+v (%s)", disp, res.Flatten())
	}
}

// TestAuthzGraphToolsGating pins that the two tools are given to workers only when
// the flag is on.
func TestAuthzGraphToolsGating(t *testing.T) {
	has := func(tools []actool.CoreTool, name string) bool {
		for _, tool := range tools {
			if tool.Name() == name {
				return true
			}
		}
		return false
	}
	off := NewToolSet(nil, "worker")
	if has(off.WorkerTools(), "record_object") || has(off.WorkerTools(), "record_authz_test") {
		t.Fatal("worker authz tools must be absent when ARTEX_AUTHZ_GRAPH_ENABLED is unset")
	}
	if has(off.PlannerTools(), "dispatch_authz_tests") {
		t.Fatal("dispatch_authz_tests must be absent from PlannerTools when the flag is unset")
	}
	t.Setenv("ARTEX_AUTHZ_GRAPH_ENABLED", "1")
	on := NewToolSet(nil, "worker")
	if !has(on.WorkerTools(), "record_object") || !has(on.WorkerTools(), "record_authz_test") {
		t.Fatal("worker authz tools must be present when the flag is on")
	}
	if !has(on.PlannerTools(), "dispatch_authz_tests") {
		t.Fatal("dispatch_authz_tests must be present in PlannerTools when the flag is on")
	}
}
