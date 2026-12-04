package agent

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// plannerOpsTop is how many operations each list of the planner's operations
// block shows.
const plannerOpsTop = 8

// operationsField is the envelope field name of the operation lines.
const operationsField = "endpoint_operations"

// operationsBlock is the planner's view of the endpoint operations in scope
// (GraphQL queries/mutations, JSON-RPC methods, SOAP actions, dispatcher
// values), measured by code from recorded traffic: how many this task has
// called, which it has not, and the authz candidates — an operation answered
// with 2xx to one identity that this task never sent as another identity. The
// operation names come from target traffic, so the lines are framed as data.
func (t *ToolSet) operationsBlock(env dataEnvelope) string {
	if t.as == nil || t.taskID <= 0 {
		return ""
	}
	ops, idents, err := t.as.TaskOperations(t.taskID)
	if err != nil || len(ops) == 0 {
		return ""
	}
	return renderOperationsBlock(ops, idents, "task:"+strconv.FormatInt(t.taskID, 10), env)
}

func renderOperationsBlock(ops []db.TaskOperation, idents []string, owner string, env dataEnvelope) string {
	kinds := map[string]int{}
	called := 0
	var notCalled, authz []string
	rank := func(op string) int { // mutations and RPC writes first
		switch {
		case strings.Contains(op, ":mutation "):
			return 0
		case strings.HasPrefix(op, "graphql:"):
			return 2
		}
		return 1
	}
	sort.SliceStable(ops, func(i, j int) bool { return rank(ops[i].Operation) < rank(ops[j].Operation) })
	for _, o := range ops {
		k, _, _ := strings.Cut(o.Operation, ":")
		kinds[k]++
		label := o.Method + " " + o.URL + " " + o.Operation
		mine := o.Seen[owner]
		if len(mine) > 0 {
			called++
		} else {
			notCalled = append(notCalled, label)
		}
		// Who got a 2xx anywhere (this task, another task, the program's recording).
		var okBy []string
		for _, actors := range o.Seen {
			for a, r := range actors {
				if r.OK > 0 && a != "anonymous" && a != "unlabelled" && !contains(okBy, a) {
					okBy = append(okBy, a)
				}
			}
		}
		if len(okBy) == 0 {
			continue
		}
		var never []string
		for _, id := range idents {
			if _, sent := mine[id]; !sent && !contains(okBy, id) {
				never = append(never, id)
			}
		}
		if _, sent := mine["anonymous"]; !sent {
			never = append(never, "anonymous")
		}
		if len(never) > 0 {
			sort.Strings(okBy)
			authz = append(authz, fmt.Sprintf("%s: 2xx as %s; never sent by this task as %s", label, strings.Join(okBy, "/"), strings.Join(never, "/")))
		}
	}
	var kparts []string
	for _, k := range []string{"graphql", "jsonrpc", "soap", "param"} {
		if kinds[k] > 0 {
			kparts = append(kparts, fmt.Sprintf("%s %d", k, kinds[k]))
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n\n[Endpoint operations] %d in scope (%s), measured from recorded traffic; this task has called %d. "+
		"Send requests as an identity with the X-Bountex-Identity header so each call is attributed.", len(ops), strings.Join(kparts, ", "), called)
	list := func(title string, lines []string) {
		if len(lines) == 0 {
			return
		}
		shown := lines
		if len(shown) > plannerOpsTop {
			shown = shown[:plannerOpsTop]
		}
		fmt.Fprintf(&b, "\n%s (%d):\n", title, len(lines))
		b.WriteString(env.wrap(operationsField, "- "+strings.Join(shown, "\n- ")))
		if len(lines) > plannerOpsTop {
			b.WriteString("\n…")
		}
	}
	list("Authz candidates", authz)
	list("Not yet called by this task", notCalled)
	return b.String()
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
