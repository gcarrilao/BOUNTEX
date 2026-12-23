package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A program as signup_report (bountyhound) reports it, with only the fields the
// provisioner needs: the H1 handle and the program's scope rules.
type reconProgram struct {
	Program string `json:"program"`
	Scope   []struct {
		Kind    string `json:"kind"`    // "include" | "exclude"
		Pattern string `json:"pattern"` // "*.example.com" | "app.example.com"
	} `json:"scope"`
	H1 *reconH1 `json:"h1"` // program-quality signals from the H1 hackers API (nil until h1-sync fills them)
	// RegisterURLs are the program's self-serve B2C/B2B signup/register surfaces
	// with their difficulty. Internal federated-SSO logins (Google/Microsoft/Okta)
	// are not self-serve and never appear here. Stored as per-program signup
	// surfaces (db.company_signup_surfaces) so the "login" worth-signal is per
	// surface, not per program.
	RegisterURLs []struct {
		URL    string `json:"url"`
		Signup string `json:"signup"`
		Source string `json:"source"`
	} `json:"register_urls"`
}

// reconH1 is the per-program quality signal the signup report carries from
// bountyhound's H1 sync, used to label which programs are worth prioritising.
type reconH1 struct {
	FastPayments       *bool    `json:"fast_payments"`
	TriageActive       *bool    `json:"triage_active"`
	StartedAcceptingAt string   `json:"started_accepting_at"`
	SafeHarbor         *bool    `json:"safe_harbor"`
	SignalRequirement  *float64 `json:"signal_requirement"`
	ReportsForUser     *int     `json:"reports_for_user"`
}

type reconReport struct {
	Programs []reconProgram `json:"programs"`
}

// provisionResult summarizes one provisioning pass.
type provisionResult struct {
	Programs     int      `json:"programs"`
	Created      int      `json:"created"`
	Existed      int      `json:"existed"`
	ScopeAdded   int      `json:"scope_added"`
	ScopeInvalid int      `json:"scope_invalid"`
	NoScope      []string `json:"no_scope,omitempty"` // handles the report had no usable include for
	Errors       []string `json:"errors,omitempty"`
}

// scopeIncludes turns a program's include rules into BOUNTEX scope inputs. The
// registrable-domain classification (and the "exact host, no subdomains" case)
// happens server-side in db.ParseScopeInput, so the raw pattern is passed
// through. Excludes are deliberately NOT provisioned: a BOUNTEX exclusion
// collapses to the registrable domain, which would over-exclude bountyhound's
// host-level out-of-scope entries (e.g. one excluded host would block the whole
// domain). Host-level exclusions are a separate follow-up.
func scopeIncludes(p reconProgram) []db.ScopeInput {
	var in []db.ScopeInput
	seen := map[string]bool{}
	for _, r := range p.Scope {
		if r.Kind != "include" {
			continue
		}
		v := strings.TrimSpace(r.Pattern)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		in = append(in, db.ScopeInput{Value: v})
	}
	return in
}

// provisionFromRecon fetches signup_report and, for every program that does not
// exist yet, creates a company named after its H1 handle with its in-scope
// domains. Idempotent: a program whose (normalized) name already exists is left
// untouched, so the operator's own edits are never overwritten.
func (s *Server) provisionFromRecon(ctx context.Context) (provisionResult, error) {
	var res provisionResult
	if signupConfig.URL == "" || signupConfig.Token == "" {
		return res, errors.New("recon pipeline not connected (ARTEX_SIGNUP_URL/ARTEX_SIGNUP_TOKEN unset)")
	}
	cs := s.companyStore()
	if cs == nil {
		return res, errors.New("database unavailable")
	}
	raw, err := signupFetch(ctx, signupConfig.URL, signupConfig.Token)
	if err != nil {
		return res, err
	}
	var rep reconReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return res, errors.New("recon pipeline returned non-JSON")
	}
	res.Programs = len(rep.Programs)
	for _, p := range rep.Programs {
		name := strings.TrimSpace(p.Program)
		if name == "" {
			continue
		}
		inputs := scopeIncludes(p)
		if len(inputs) == 0 {
			res.NoScope = append(res.NoScope, name)
			continue
		}
		_, added, _, invalid, _, err := cs.CreateCompanyWithScope(name, "", inputs, "recon")
		switch {
		case err == nil:
			res.Created++
			res.ScopeAdded += added
			res.ScopeInvalid += invalid
		case errors.Is(err, db.ErrCompanyNameConflict):
			res.Existed++
		default:
			res.Errors = append(res.Errors, name+": "+err.Error())
		}
	}
	return res, nil
}

// extReconProvision (POST /api/recon/provision) provisions BOUNTEX programs from
// the recon pipeline on demand (the extension's "sync programs" button). The
// same work runs periodically in reconProvisionLoop; this gives the operator an
// immediate pass with counts. Behind requireAuth like the rest of /api.
func (s *Server) extReconProvision(w http.ResponseWriter, r *http.Request) {
	if signupConfig.URL == "" || signupConfig.Token == "" {
		writeErr(w, 503, "the recon pipeline is not connected (ARTEX_SIGNUP_URL/ARTEX_SIGNUP_TOKEN unset)")
		return
	}
	res, err := s.provisionFromRecon(r.Context())
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// reconProvisionLoop auto-creates BOUNTEX programs from the recon pipeline: a
// first bulk pass shortly after startup, then every 30 minutes so a program that
// newly gains a login/register surface shows up on its own. No-op when the recon
// pipeline is not configured.
func (s *Server) reconProvisionLoop(ctx context.Context) {
	if signupConfig.URL == "" || signupConfig.Token == "" {
		return
	}
	timer := time.NewTimer(2 * time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			res, err := s.provisionFromRecon(ctx)
			if err != nil {
				log.Printf("recon provision: %v", err)
			} else if res.Created > 0 {
				log.Printf("recon provision: created %d program(s), %d scope rules", res.Created, res.ScopeAdded)
			}
			// Keep the program-list labels fresh (login / account / cloudflare) so a
			// newly provisioned program is immediately filterable.
			if lr, lerr := s.deriveCompanyLabels(ctx); lerr != nil {
				log.Printf("recon provision: label derive: %v", lerr)
			} else {
				log.Printf("recon provision: labelled %d program(s) %v", lr.Companies, lr.Counts)
			}
			timer.Reset(30 * time.Minute)
		}
	}
}
