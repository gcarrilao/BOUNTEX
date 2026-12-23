package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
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

// isQualityLabel reports whether a label is one of the H1 prioritisation labels
// (the ones derived from the recon report, preserved when the report is unusable).
func isQualityLabel(l string) bool {
	switch l {
	case "fresh", "fast-pay", "managed", "low-barrier", "safe-harbor", "untouched":
		return true
	}
	return false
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

	// login set + H1 quality signals from the recon signup report. reportOK stays
	// false on any fetch error, non-JSON (e.g. a truncated oversized report) or an
	// empty program list. When it is false we must PRESERVE the login/quality labels
	// we already hold instead of wiping them: ReplaceAutoLabels clears every auto
	// row first, so feeding it an empty login set used to erase every login/quality
	// label — and that recompute runs 2 min after each startup, so a flaky upstream
	// left the operator with fewer labelled programs on every deploy.
	login := map[string]bool{}
	h1 := map[string]*reconH1{}
	reportOK := false
	if signupConfig.URL != "" && signupConfig.Token != "" {
		if raw, ferr := signupFetch(ctx, signupConfig.URL, signupConfig.Token); ferr == nil {
			var rep reconReport
			if json.Unmarshal(raw, &rep) == nil && len(rep.Programs) > 0 {
				reportOK = true
				for _, p := range rep.Programs {
					if n := db.NormalizeCompanyName(p.Program); n != "" {
						login[n] = true
						if p.H1 != nil {
							h1[n] = p.H1
						}
					}
				}
			} else {
				log.Printf("company labels: recon report unusable (empty or non-JSON); preserving existing login/quality labels")
			}
		} else {
			log.Printf("company labels: recon fetch failed (%v); preserving existing login/quality labels", ferr)
		}
	}

	// When the report is unusable, carry forward the login + H1 quality labels we
	// already hold so the recompute never drops them. account/cloudflare still
	// refresh below from reliable local signals.
	var prior map[int64][]string
	if !reportOK {
		if prior, err = cs.AllCompanyLabels(); err != nil {
			return res, err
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
		if reportOK {
			if login[c.NKey] {
				ls = append(ls, "login")
			}
			ls = append(ls, h1QualityLabels(h1[c.NKey])...)
		} else {
			// Preserve previously-derived login + H1 quality labels.
			for _, l := range prior[c.ID] {
				if l == "login" || isQualityLabel(l) {
					ls = append(ls, l)
				}
			}
		}
		if accounts[c.ID] {
			ls = append(ls, "account")
		}
		if companyMatchesHostSuffix(c, cfSuffixes) {
			ls = append(ls, "cloudflare")
		}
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
