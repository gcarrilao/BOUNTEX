package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSignupWorklistProxiesReport(t *testing.T) {
	SetSignupConfig("http://windmill/signup", "tok")
	t.Cleanup(func() { SetSignupConfig("", "") })
	orig := signupFetch
	t.Cleanup(func() { signupFetch = orig })
	var gotToken string
	signupFetch = func(ctx context.Context, url, token string) ([]byte, error) {
		gotToken = token
		return []byte(`{"programs_with_signup":2,"programs":[{"program":"acme","register_urls":[{"url":"https://acme/signup","signup":"easy"}]}]}`), nil
	}

	s := &Server{}
	rr := httptest.NewRecorder()
	s.extSignupWorklist(rr, httptest.NewRequest(http.MethodGet, "/api/recon/signup_worklist", nil))

	if rr.Code != 200 {
		t.Fatalf("status %d: %s", rr.Code, rr.Body)
	}
	if gotToken != "tok" {
		t.Fatalf("token not passed through: %q", gotToken)
	}
	var out map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if out["programs_with_signup"].(float64) != 2 {
		t.Fatalf("report not relayed: %v", out)
	}
}

func TestSignupWorklistUnconfigured(t *testing.T) {
	SetSignupConfig("", "")
	s := &Server{}
	rr := httptest.NewRecorder()
	s.extSignupWorklist(rr, httptest.NewRequest(http.MethodGet, "/api/recon/signup_worklist", nil))
	if rr.Code != 503 {
		t.Fatalf("want 503 when unconfigured, got %d", rr.Code)
	}
}
