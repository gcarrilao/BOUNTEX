package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// freshWindow: a program whose H1 intake opened within this window counts as
// "fresh" — newer programs have had fewer hackers through them, so less picked over.
const freshWindow = 24 * 30 * 24 * time.Hour // ~24 months

// h1QualityLabels maps a program's H1 signals to prioritisation labels:
//
//	fresh       — intake opened recently (less competition).
//	fast-pay    — the program pays bounties fast.
//	managed     — HackerOne runs the triage (more consistent response).
//	low-barrier — no reputation/signal needed to submit a report.
//	safe-harbor — gold-standard safe harbour (safer to test).
//	untouched   — we have not filed a report here yet.
func h1QualityLabels(q *reconH1) []string {
	if q == nil {
		return nil
	}
	var ls []string
	if t, err := time.Parse(time.RFC3339, q.StartedAcceptingAt); err == nil && time.Since(t) < freshWindow {
		ls = append(ls, "fresh")
	}
	if q.FastPayments != nil && *q.FastPayments {
		ls = append(ls, "fast-pay")
	}
	if q.TriageActive != nil && *q.TriageActive {
		ls = append(ls, "managed")
	}
	if q.SignalRequirement == nil || *q.SignalRequirement <= 0 {
		ls = append(ls, "low-barrier")
	}
	if q.SafeHarbor != nil && *q.SafeHarbor {
		ls = append(ls, "safe-harbor")
	}
	if q.ReportsForUser == nil || *q.ReportsForUser == 0 {
		ls = append(ls, "untouched")
	}
	return ls
}

// Auto-derived company labels power the program-list filter. A company is worth
// minting a login for when it is labelled "login" and not "account" and not
// hard-gated ("cloudflare"). The labels come from signals that already exist:
//
//	login      — the recon signup report lists it (every program there has a
//	             login/register surface).
//	account    — a stored credential or identity exists (the login is done).
//	cloudflare — a scope host matches the Cloudflare-gated relay host list
//	             (ARTEX_UPSTREAM_SOCKS_HOSTS).
type labelDeriveResult struct {
	Companies int            `json:"companies"`
	Counts    map[string]int `json:"counts"`
}

func (s *Server) deriveCompanyLabels(ctx context.Context) (labelDeriveResult, error) {
	res := labelDeriveResult{Counts: map[string]int{}}
	cs := s.companyStore()
	if cs == nil {
		return res, errors.New("database unavailable")
	}
	companies, err := cs.ListCompanies()
	if err != nil {
		return res, err
	}

	// login set + H1 quality signals from the recon signup report; skipped (not
	// fatal) if the recon pipeline is not connected or the fetch fails.
	login := map[string]bool{}
	h1 := map[string]*reconH1{}
	if signupConfig.URL != "" && signupConfig.Token != "" {
		if raw, ferr := signupFetch(ctx, signupConfig.URL, signupConfig.Token); ferr == nil {
			var rep reconReport
			if json.Unmarshal(raw, &rep) == nil {
				for _, p := range rep.Programs {
					if n := db.NormalizeCompanyName(p.Program); n != "" {
						login[n] = true
						if p.H1 != nil {
							h1[n] = p.H1
						}
					}
				}
			}
		}
	}

	accounts, err := cs.CompaniesWithAccount()
	if err != nil {
		return res, err
	}
	cfSuffixes := sandbox.ParseCSV(os.Getenv("ARTEX_UPSTREAM_SOCKS_HOSTS"))

	out := map[int64][]string{}
	for _, c := range companies {
		var ls []string
		if login[c.NKey] {
			ls = append(ls, "login")
		}
		if accounts[c.ID] {
			ls = append(ls, "account")
		}
		if companyMatchesHostSuffix(c, cfSuffixes) {
			ls = append(ls, "cloudflare")
		}
		ls = append(ls, h1QualityLabels(h1[c.NKey])...)
		if len(ls) > 0 {
			out[c.ID] = ls
			for _, l := range ls {
				res.Counts[l]++
			}
		}
	}
	if err := cs.ReplaceAutoLabels(out); err != nil {
		return res, err
	}
	res.Companies = len(out)
	return res, nil
}

// companyMatchesHostSuffix reports whether any of the company's scope hosts is,
// or sits under, one of the given host suffixes.
func companyMatchesHostSuffix(c *db.CompanyWithScope, suffixes []string) bool {
	if len(suffixes) == 0 {
		return false
	}
	for _, rule := range c.Scope {
		host := strings.ToLower(strings.Trim(strings.TrimSpace(rule.Domain), "."))
		if host == "" {
			continue
		}
		host = strings.TrimPrefix(host, "*.")
		for _, suf := range suffixes {
			suf = strings.ToLower(strings.Trim(strings.TrimSpace(suf), "."))
			if suf == "" {
				continue
			}
			if host == suf || strings.HasSuffix(host, "."+suf) {
				return true
			}
		}
	}
	return false
}

// POST /api/companies/labels/derive — recompute every auto label.
func (s *Server) deriveCompanyLabelsHandler(w http.ResponseWriter, r *http.Request) {
	res, err := s.deriveCompanyLabels(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// POST /api/companies/{id}/labels {label} — add a manual label.
func (s *Server) addCompanyLabel(w http.ResponseWriter, r *http.Request) {
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var req struct {
		Label string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if strings.TrimSpace(req.Label) == "" {
		writeErr(w, 400, "label required")
		return
	}
	if err := cs.SetCompanyLabel(id, req.Label, "manual"); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// DELETE /api/companies/{id}/labels/{label} — remove a label (any source).
func (s *Server) deleteCompanyLabel(w http.ResponseWriter, r *http.Request) {
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	if err := cs.DeleteCompanyLabel(id, r.PathValue("label")); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
