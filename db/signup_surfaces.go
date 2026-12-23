package db

import "strings"

// =====================================================================
// Company signup surfaces
//
// A signup surface is one self-serve B2C/B2B register URL a program exposes,
// with its difficulty (signup) and where recon found it (source). It replaces
// the coarse program-level "has a login" bit: a program is worth minting a login
// for when it has at least one *capturable* surface.
//
// capturable / flag_reason are operator state. The periodic report sync
// (UpsertSignupSurfaces) refreshes signup/source for known URLs and inserts new
// ones, but NEVER overwrites capturable/flag_reason — a surface flagged as
// federated-SSO (or flagged by hand) stays flagged across every sync. Surfaces
// missing from a later report are kept, not deleted, so a flag is never lost to
// a transient report.
// =====================================================================

// SignupSurface is one company_signup_surfaces row.
type SignupSurface struct {
	ID         int64  `json:"id"`
	CompanyID  int64  `json:"company_id"`
	URL        string `json:"url"`
	Signup     string `json:"signup"`
	Source     string `json:"source"`
	Capturable bool   `json:"capturable"`
	FlagReason string `json:"flag_reason"`
}

// UpsertSignupSurfaces syncs a company's signup surfaces from the recon report in
// one transaction. For each incoming URL it inserts a new row (capturable=true by
// default) or, on conflict, refreshes only signup/source — capturable and
// flag_reason are deliberately left untouched so an operator/SSO flag survives.
// Surfaces already stored but absent from the incoming list are NOT deleted.
func (s *CompanyStore) UpsertSignupSurfaces(companyID int64, surfaces []SignupSurface) error {
	if len(surfaces) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, sf := range surfaces {
		url := strings.TrimSpace(sf.URL)
		if url == "" {
			continue
		}
		if _, err := tx.Exec(`
INSERT INTO company_signup_surfaces (company_id, url, signup, source)
VALUES ($1, $2, $3, $4)
ON CONFLICT (company_id, url) DO UPDATE SET
    signup = EXCLUDED.signup,
    source = EXCLUDED.source,
    updated_at = now()`,
			companyID, url, sf.Signup, sf.Source); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListSignupSurfaces returns a company's signup surfaces, capturable ones first,
// then by url. With capturableOnly, flagged surfaces are omitted.
func (s *CompanyStore) ListSignupSurfaces(companyID int64, capturableOnly bool) ([]SignupSurface, error) {
	q := `
SELECT id, company_id, url, signup, source, capturable, flag_reason
FROM company_signup_surfaces
WHERE company_id = $1`
	if capturableOnly {
		q += ` AND capturable`
	}
	q += ` ORDER BY capturable DESC, url`
	rows, err := s.db.Query(q, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SignupSurface, 0)
	for rows.Next() {
		var sf SignupSurface
		if err := rows.Scan(&sf.ID, &sf.CompanyID, &sf.URL, &sf.Signup, &sf.Source, &sf.Capturable, &sf.FlagReason); err != nil {
			return nil, err
		}
		out = append(out, sf)
	}
	return out, rows.Err()
}

// FlagSignupSurface marks (company_id, url) not-capturable with a reason. It
// upserts, so flagging a URL the report has not synced yet still records the
// flag — the later sync will refresh signup/source without clearing it.
func (s *CompanyStore) FlagSignupSurface(companyID int64, url, reason string) error {
	_, err := s.db.Exec(`
INSERT INTO company_signup_surfaces (company_id, url, capturable, flag_reason)
VALUES ($1, $2, false, $3)
ON CONFLICT (company_id, url) DO UPDATE SET
    capturable = false,
    flag_reason = $3,
    updated_at = now()`,
		companyID, strings.TrimSpace(url), reason)
	return err
}

// UnflagSignupSurface re-enables (company_id, url): capturable=true, no reason.
func (s *CompanyStore) UnflagSignupSurface(companyID int64, url string) error {
	_, err := s.db.Exec(`
UPDATE company_signup_surfaces
SET capturable = true, flag_reason = '', updated_at = now()
WHERE company_id = $1 AND url = $2`,
		companyID, strings.TrimSpace(url))
	return err
}

// CompaniesWithCapturableSurface returns the set of company ids that hold at
// least one capturable signup surface — i.e. are worth minting a login for.
func (s *CompanyStore) CompaniesWithCapturableSurface() (map[int64]bool, error) {
	rows, err := s.db.Query(`SELECT DISTINCT company_id FROM company_signup_surfaces WHERE capturable`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
