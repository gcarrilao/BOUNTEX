package server

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestProvisionFromReconCreatesAndIsIdempotent(t *testing.T) {
	s, _ := ingestServer(t)

	SetSignupConfig("http://recon.invalid/signup_report", "test-token")
	defer SetSignupConfig("", "")
	orig := signupFetch
	defer func() { signupFetch = orig }()

	stamp := time.Now().UnixNano()
	h1 := fmt.Sprintf("acme-%d", stamp)    // has usable scope
	h2 := fmt.Sprintf("noscope-%d", stamp) // only an exclude -> no include to provision
	signupFetch = func(ctx context.Context, url, token string) ([]byte, error) {
		return []byte(fmt.Sprintf(`{"programs":[
			{"program":%q,"scope":[
				{"kind":"include","pattern":"*.acme-%d.example"},
				{"kind":"exclude","pattern":"secret.acme-%d.example"}]},
			{"program":%q,"scope":[{"kind":"exclude","pattern":"x.noscope-%d.example"}]}
		]}`, h1, stamp, stamp, h2, stamp)), nil
	}

	res, err := s.provisionFromRecon(context.Background())
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	if res.Created != 1 {
		t.Fatalf("created=%d want 1 (%+v)", res.Created, res)
	}
	if res.ScopeAdded < 1 {
		t.Fatalf("scope_added=%d want >=1", res.ScopeAdded)
	}
	if len(res.NoScope) != 1 || res.NoScope[0] != h2 {
		t.Fatalf("no_scope=%v want [%s]", res.NoScope, h2)
	}

	// Second pass: the created program already exists, nothing new.
	res2, err := s.provisionFromRecon(context.Background())
	if err != nil {
		t.Fatalf("provision 2: %v", err)
	}
	if res2.Created != 0 || res2.Existed != 1 {
		t.Fatalf("second pass created=%d existed=%d want 0/1 (%+v)", res2.Created, res2.Existed, res2)
	}
}

func TestProvisionFromReconUnconfigured(t *testing.T) {
	s, _ := ingestServer(t)
	SetSignupConfig("", "")
	if _, err := s.provisionFromRecon(context.Background()); err == nil {
		t.Fatal("expected an error when the recon pipeline is not configured")
	}
}
