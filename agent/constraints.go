package agent

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// constraintBlock renders this task's operation constraints (task_constraints) as a
// high-priority block appended to the planner/worker system prompt. allow/deny are
// grouped; empty string when there are no constraints (or ts is nil). The framing
// deliberately puts these ABOVE the exploration/expansion heuristics so a declared
// boundary wins the tug-of-war against "chase another entry surface".
func constraintBlock(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	rows, err := ts.ListConstraints()
	if err != nil || len(rows) == 0 {
		return ""
	}
	var allow, deny []string
	for _, c := range rows {
		text := strings.TrimSpace(c.Text)
		if text == "" {
			continue
		}
		if c.Kind == "allow" {
			allow = append(allow, "- "+text)
		} else {
			deny = append(deny, "- "+text)
		}
	}
	if len(allow) == 0 && len(deny) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Operation constraints (highest priority, above every exploration/expansion heuristic below; before generating any intent or executing any action you must first self-check for violations — if it violates a constraint, do not proceed)]:")
	if len(allow) > 0 {
		b.WriteString("\nAllowed operations:\n")
		b.WriteString(strings.Join(allow, "\n"))
	}
	if len(deny) > 0 {
		b.WriteString("\nForbidden operations:\n")
		b.WriteString(strings.Join(deny, "\n"))
	}
	b.WriteString("\n(Discovering a new target/port/host outside the constraints does not grant authorization: unless it falls within the allowed range above, record it as an out-of-scope fact and skip it — do not spawn intents or execute actions for it.)")
	return b.String()
}

// exploitPolicyBlock renders the task's post-exploitation policy for the
// planner/worker system prompt. It is always injected (independent of the
// constraint-injection setting): it is a task setting, not an operator note.
// The deterministic half lives in guard (intercept.MatchPostExploit).
func exploitPolicyBlock(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	on, err := ts.PostExploitation()
	if err != nil {
		on = false
	}
	if on {
		return "\n\n[Post-exploitation: ENABLED for this task] The operator allows escalating confirmed vulnerabilities " +
			"(e.g. SQLi → OS command execution, credential reuse, pivoting) to demonstrate full impact. Stay within scope and " +
			"keep changes reversible; record what you changed so it can be cleaned up."
	}
	return "\n\n[Post-exploitation: DISABLED for this task (highest priority, like an operation constraint)] " +
		"The cap is on dangerous weaponization, NOT on proving real impact. " +
		"ALLOWED — demonstrate the full impact of non-code-execution findings: for authorization/IDOR/BOLA, " +
		"business-logic, account-takeover and in-app privilege-escalation bugs, go beyond a single request to show the " +
		"true blast radius. Access or modify another identity's objects, enumerate a handful of other resources to prove " +
		"the access is systemic (not a one-off), and chain the flaw to its business consequence (e.g. take over the " +
		"victim test account, change its email/password, read/alter its orders). Use your own registered test identities " +
		"as the victims wherever possible; keep changes reversible and record what you changed. " +
		"NEVER (hard cap, even with post-exploitation off): escalate into code/OS command execution (e.g. SQLi → " +
		"COPY TO PROGRAM / xp_cmdshell / INTO OUTFILE, file write → webshell), open shells or reverse shells, read or " +
		"write server files beyond a single harmless proof, bulk-exfiltrate data (no dumps of whole tables of users, " +
		"orders or payment data — a few records to prove the pattern is enough), crack or reuse harvested credentials " +
		"against other systems, pivot to internal hosts, or create persistence. Describe those escalation paths in the " +
		"report instead of executing them. Planner: do not create intents whose purpose is code execution, persistence, " +
		"destruction or bulk extraction; DO create intents that prove the full authorization or business impact of an " +
		"already-confirmed finding."
}
