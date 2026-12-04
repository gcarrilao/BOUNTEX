package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestRenderOperationsBlock(t *testing.T) {
	ops := []db.TaskOperation{
		{Method: "POST", URL: "https://x/graphql", Operation: "graphql:query Me",
			Seen: map[string]map[string]db.OperationSeen{"task:4": {"attacker": {Status: 200, N: 1, OK: 1}, "victim": {Status: 200, N: 1, OK: 1}, "anonymous": {Status: 401, N: 1}}}},
		{Method: "POST", URL: "https://x/graphql", Operation: "graphql:mutation ShareFile",
			Seen: map[string]map[string]db.OperationSeen{"program:21": {"victim": {Status: 200, N: 3, OK: 3}}}},
		{Method: "POST", URL: "https://x/graphql", Operation: "graphql:query Files"},
	}
	out := renderOperationsBlock(ops, []string{"attacker", "victim"}, "task:4", dataEnvelope{})
	for _, want := range []string{
		"3 in scope (graphql 3)", "this task has called 1",
		"graphql:mutation ShareFile: 2xx as victim; never sent by this task as attacker/anonymous",
		"Not yet called by this task (2)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "graphql:query Me: 2xx") {
		t.Errorf("an operation every identity already called is an authz candidate:\n%s", out)
	}
}
