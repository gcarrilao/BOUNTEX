package server

import "testing"

func TestSpeaksJSONAPI(t *testing.T) {
	cases := []struct {
		status int
		ct     string
		want   bool
	}{
		{200, "application/graphql-response+json; charset=utf-8", true},
		{401, "application/json", true},
		{400, "application/json", true},
		{404, "application/json", false},
		{200, "text/html; charset=utf-8", false},
		{200, "application/javascript", false},
		{405, "text/plain", false},
	}
	for _, c := range cases {
		if got := speaksJSONAPI(c.status, c.ct); got != c.want {
			t.Errorf("speaksJSONAPI(%d, %q) = %v, want %v", c.status, c.ct, got, c.want)
		}
	}
}

func TestOpURLAndHeadFields(t *testing.T) {
	if got := opURL("https://x/graphql?query=%7B%7D#f"); got != "https://x/graphql" {
		t.Errorf("opURL = %q", got)
	}
	h := headFields("POST /graphql HTTP/2.0\nHost: x\nContent-Type: application/json\nX-A: b: c\n")
	if h.Get("Content-Type") != "application/json" || h.Get("X-A") != "b: c" || h.Get("Host") != "x" {
		t.Errorf("headFields = %v", h)
	}
}
