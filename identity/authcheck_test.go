package identity

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestJudgeAuthCheck(t *testing.T) {
	cases := []struct {
		name   string
		ac     db.AuthCheck
		status int
		body   string
		want   bool
	}{
		{"no criteria, 2xx is live", db.AuthCheck{}, 200, "", true},
		{"no criteria, 302 is not live", db.AuthCheck{}, 302, "", false},
		{"no criteria, 401 is not live", db.AuthCheck{}, 401, "", false},
		{"status match", db.AuthCheck{Status: 200}, 200, "anything", true},
		{"status mismatch", db.AuthCheck{Status: 200}, 403, "anything", false},
		{"expr present", db.AuthCheck{Expr: "\"id\":1001"}, 200, `{"id":1001}`, true},
		{"expr absent", db.AuthCheck{Expr: "\"id\":1001"}, 200, `{"id":2}`, false},
		{"status+expr both hold", db.AuthCheck{Status: 200, Expr: "admin"}, 200, "role=admin", true},
		{"status ok but expr absent", db.AuthCheck{Status: 200, Expr: "admin"}, 200, "role=user", false},
		{"expr ok but status wrong", db.AuthCheck{Status: 200, Expr: "admin"}, 500, "role=admin", false},
	}
	for _, c := range cases {
		if got := JudgeAuthCheck(c.ac, c.status, c.body); got != c.want {
			t.Errorf("%s: JudgeAuthCheck=%v, want %v", c.name, got, c.want)
		}
	}
}
