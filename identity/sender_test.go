package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

type captureReplayer struct {
	got  traffic.ReplayRequest
	resp traffic.ReplayResult
}

func (c *captureReplayer) Replay(_ context.Context, req traffic.ReplayRequest) (traffic.ReplayResult, error) {
	c.got = req
	return c.resp, nil
}

type denyScope struct{ err error }

func (d denyScope) InScope(context.Context, string) error { return d.err }

func headerMap(hs []traffic.ReplayHeader) map[string]string {
	m := map[string]string{}
	for _, h := range hs {
		m[h.Name] = h.Value
	}
	return m
}

func TestSendAsInjectsParts(t *testing.T) {
	rep := &captureReplayer{resp: traffic.ReplayResult{
		Status:     200,
		Raw:        "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"id\":1}",
		Headers:    []traffic.ReplayHeader{{Name: "Content-Type", Value: "application/json"}},
		ExchangeID: "1764800000-0007",
	}}
	s := &TrafficSender{Replayer: rep}
	ident := db.Identity{Parts: db.IdentityParts{
		Cookie:  "sid=abc",
		Bearer:  "tok123",
		Headers: map[string]string{"X-Org": "42"},
	}}

	resp, err := s.SendAs(context.Background(), ident, Request{URL: "https://api.example.com/me"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 || resp.Body != `{"id":1}` {
		t.Fatalf("resp = %+v", resp)
	}
	if resp.ExchangeID != "1764800000-0007" || resp.Headers["Content-Type"] != "application/json" {
		t.Fatalf("exchange id / headers not carried: %+v", resp)
	}
	h := headerMap(rep.got.Headers)
	if h["Cookie"] != "sid=abc" {
		t.Errorf("Cookie = %q", h["Cookie"])
	}
	if h["Authorization"] != "Bearer tok123" {
		t.Errorf("Authorization = %q", h["Authorization"])
	}
	if h["X-Org"] != "42" {
		t.Errorf("X-Org = %q", h["X-Org"])
	}
	if rep.got.Method != "GET" {
		t.Errorf("Method = %q, want defaulted GET", rep.got.Method)
	}
}

func TestSendAsBearerPrefixNotDoubled(t *testing.T) {
	rep := &captureReplayer{resp: traffic.ReplayResult{Status: 200, Raw: "HTTP/1.1 200 OK\n\nok"}}
	s := &TrafficSender{Replayer: rep}
	ident := db.Identity{Parts: db.IdentityParts{Bearer: "Bearer already"}}
	if _, err := s.SendAs(context.Background(), ident, Request{URL: "https://x/"}); err != nil {
		t.Fatal(err)
	}
	if got := headerMap(rep.got.Headers)["Authorization"]; got != "Bearer already" {
		t.Errorf("Authorization = %q, want no double Bearer", got)
	}
}

func TestSendAsScopeRefusal(t *testing.T) {
	rep := &captureReplayer{}
	s := &TrafficSender{Replayer: rep, Scope: denyScope{err: errors.New("out of scope")}}
	_, err := s.SendAs(context.Background(), db.Identity{}, Request{URL: "https://evil/"})
	if err == nil {
		t.Fatal("want scope refusal")
	}
	if rep.got.URL != "" {
		t.Error("must not send when out of scope")
	}
}
