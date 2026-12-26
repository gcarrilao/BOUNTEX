package agent

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
)

// Impact-gating (gated by ARTEX_IMPACT_GATING_ENABLED, off by default). A worker
// run starts with a cheap PROBE budget (a few active tool steps); its budget is
// lifted to full only when the run observes concrete trust-boundary evidence —
// never a vuln-class label, never the worker's self-declared importance. The
// checkpoint lives in the engine's PreToolUse/PostToolUse hooks, so the worker
// cannot talk its way past it. Two relief valves keep it from shallow-closing a
// real lead: the planner PRE-AUTHORIZES depth on a high-priority (or payload
// deep=true) intent — the gate never applies there — and a gated worker may still
// record_lead / record_object / write back, so a promising-but-unfinished surface
// is handed to the planner rather than lost.

// ImpactGatingEnv opts into impact-gating.
const ImpactGatingEnv = "ARTEX_IMPACT_GATING_ENABLED"

// ImpactProbeTurnsEnv overrides the probe allowance (active tool steps before the
// gate closes without escalation). Default defaultProbeTurns.
const ImpactProbeTurnsEnv = "ARTEX_IMPACT_PROBE_TURNS"

// ImpactDeepPriorityEnv overrides the intent priority at/above which an intent is
// pre-authorized deep (probe gate skipped). Default defaultDeepPriority.
const ImpactDeepPriorityEnv = "ARTEX_IMPACT_DEEP_PRIORITY"

const (
	defaultProbeTurns   = 15
	defaultDeepPriority = 7
)

func impactGatingEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(ImpactGatingEnv))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

func impactProbeTurns() int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(ImpactProbeTurnsEnv))); err == nil && n > 0 {
		return n
	}
	return defaultProbeTurns
}

func impactDeepPriority() int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(ImpactDeepPriorityEnv))); err == nil && n > 0 {
		return n
	}
	return defaultDeepPriority
}

// ImpactProbeWrapup is handed back in place of an active tool call once the probe
// budget is spent without trust-boundary evidence.
const ImpactProbeWrapup = "[Impact gate] This surface produced no trust-boundary evidence within the cheap probe budget — no differential across identities, no state mutation, no cross-identity object reference, no PII, no auth/session artifact. It looks low-ceiling, so stop active probing now. If a specific promising-but-unfinished direction remains, record_lead it (one sentence: what to try + what it needs + why it could matter) so the planner can re-prioritise; record_object anything you learned about the app's object model; then write back (record_fact / insert_assets / report_finding) and finish with one plain sentence. Do not keep digging a flat surface."

// impactGateFree reports whether a tool is exempt from the probe gate: the
// write-back tools plus the durable-note tools, so a gated worker can still record
// its lead, crystallise the object-graph, and persist what it found.
func impactGateFree(tool string) bool {
	switch tool {
	case "record_fact", "insert_assets", "report_finding", "update_finding_report", "record_coverage",
		"record_lead", "record_object", "record_authz_test":
		return true
	}
	return false
}

// boundaryEvidence reports whether a finished tool call is concrete evidence that
// a trust boundary is in play — structural signals produced as a byproduct of real
// testing, not a category or a self-report.
func boundaryEvidence(tool string, result []byte, isErr bool) (string, bool) {
	if isErr {
		return "", false
	}
	switch tool {
	case "report_finding":
		return "finding reported", true
	case "record_authz_test":
		if containsFold(result, "exposed") {
			return "authz exposed", true
		}
	case "authz_matrix":
		for _, m := range []string{"exposed", "differ", "mismatch", "leak", "bypass", "cross-"} {
			if containsFold(result, m) {
				return "authz differential", true
			}
		}
	}
	return "", false
}

func containsFold(b []byte, sub string) bool {
	return strings.Contains(strings.ToLower(string(b)), sub)
}

// ProbeGate enforces one worker run's impact gate. The zero value is unused; build
// it with NewProbeGate. A nil *ProbeGate is the "gate off" state and every method
// is a safe no-op, so callers never branch on nil.
type ProbeGate struct {
	mu        sync.Mutex
	probeCap  int
	steps     int
	escalated bool
	reason    string
}

// NewProbeGate returns the gate for one worker run, or nil when the gate does not
// apply: impact-gating off, no intent, or an intent the planner pre-authorized as
// deep (priority at/above the deep threshold, or payload deep=true).
func NewProbeGate(intent *db.Node) *ProbeGate {
	if !impactGatingEnabled() || intent == nil {
		return nil
	}
	if intent.Priority >= impactDeepPriority() || payloadDeep(intent) {
		return nil
	}
	return &ProbeGate{probeCap: impactProbeTurns()}
}

func payloadDeep(intent *db.Node) bool {
	if len(intent.Payload) == 0 {
		return false
	}
	var p struct {
		Deep bool `json:"deep"`
	}
	_ = json.Unmarshal(intent.Payload, &p)
	return p.Deep
}

// Step is called before a tool runs (PreToolUse). It returns (block, message):
// once the probe budget is spent without escalation, active tools are blocked with
// the wrap-up instruction; write-back / durable-note tools are always free and
// never counted.
func (g *ProbeGate) Step(tool string) (bool, string) {
	if g == nil {
		return false, ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.escalated || impactGateFree(tool) {
		return false, ""
	}
	g.steps++
	if g.steps > g.probeCap {
		return true, ImpactProbeWrapup
	}
	return false, ""
}

// Observe is called after a tool runs (PostToolUse) to escalate the gate on
// trust-boundary evidence. Idempotent once escalated.
func (g *ProbeGate) Observe(tool string, result []byte, isErr bool) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.escalated {
		return
	}
	if r, ok := boundaryEvidence(tool, result, isErr); ok {
		g.escalated, g.reason = true, r
	}
}

// Escalated reports whether the run has been lifted to full budget (true for a nil
// gate: no gate means no probe ceiling).
func (g *ProbeGate) Escalated() bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.escalated
}

// Reason is the evidence that escalated the gate (empty if not escalated).
func (g *ProbeGate) Reason() string {
	if g == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reason
}
