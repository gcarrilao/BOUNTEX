package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// signupConfig points at bountyhound's f/system/signup_report Windmill script
// (run_wait_result URL) and a token scoped to running only that script. Set by
// server.New from ARTEX_SIGNUP_URL / ARTEX_SIGNUP_TOKEN before the secret scrub.
// Zero value = the worklist endpoint reports it is not connected.
var signupConfig struct{ URL, Token string }

// SetSignupConfig sets the signup-report endpoint (startup / tests).
func SetSignupConfig(url, token string) {
	signupConfig.URL, signupConfig.Token = strings.TrimSpace(url), strings.TrimSpace(token)
}

// signupMaxBytes caps the report we read. It grows with the program list (already
// ~334 KB), so the cap is generous; crossing it must FAIL loudly, never truncate
// silently — a truncated report fails to parse and used to wipe every auto label.
const signupMaxBytes = 8 << 20 // 8 MiB

// signupClient goes straight to Windmill on the internal network, never through
// the agents' proxy.
var signupClient = &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{Proxy: nil}}

// signupFetch runs the signup-report script; tests replace it.
var signupFetch = func(ctx context.Context, url, token string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader([]byte("{}")))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := signupClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// Read one byte past the cap so an oversized report is detected and rejected
	// rather than silently truncated (truncated JSON fails to parse downstream).
	out, err := io.ReadAll(io.LimitReader(resp.Body, signupMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("recon pipeline answered %d: %.300s", resp.StatusCode, out)
	}
	if len(out) > signupMaxBytes {
		return nil, fmt.Errorf("recon pipeline report exceeds %d bytes; raise signupMaxBytes", signupMaxBytes)
	}
	return out, nil
}

// extSignupWorklist (GET /api/recon/signup_worklist) returns bountyhound's
// signup-report: per private program, the register URLs to make an account at
// and how hard each is (easy | captcha | phone | gated | spa). The capture
// extension walks this as its worklist. Behind requireAuth like the rest of the
// extension API, so the operator's session is enough; no recon token is exposed
// to the browser.
func (s *Server) extSignupWorklist(w http.ResponseWriter, r *http.Request) {
	if signupConfig.URL == "" || signupConfig.Token == "" {
		writeErr(w, 503, "the recon pipeline is not connected (ARTEX_SIGNUP_URL/ARTEX_SIGNUP_TOKEN unset)")
		return
	}
	out, err := signupFetch(r.Context(), signupConfig.URL, signupConfig.Token)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	var report any
	if err := json.Unmarshal(out, &report); err != nil {
		writeErr(w, 502, "recon pipeline returned non-JSON")
		return
	}
	writeJSON(w, 200, report)
}
