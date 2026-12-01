package identity

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// JudgeAuthCheck decides whether a response proves the identity is still logged
// in, per its AuthCheck:
//
//   - if Status is set, the response status must equal it;
//   - if Expr is set, it must be a substring of the body;
//   - if both are set, both must hold;
//   - if neither is set, any 2xx counts as live.
//
// A false verdict marks the identity stale so P2 can refresh it; it never blocks
// the caller from acting as the identity anyway.
func JudgeAuthCheck(ac db.AuthCheck, status int, body string) bool {
	if ac.Status == 0 && ac.Expr == "" {
		return status >= 200 && status < 300
	}
	if ac.Status != 0 && status != ac.Status {
		return false
	}
	if ac.Expr != "" && !strings.Contains(body, ac.Expr) {
		return false
	}
	return true
}
