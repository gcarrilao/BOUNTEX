package db

import (
	"fmt"
	"sort"
	"strings"
)

// =====================================================================
// Company labels
//
// Labels drive the program-list filter (e.g. which apps are worth minting a
// login for). Auto labels are recomputed from signals; manual labels are the
// operator's own and survive a recompute. The two never collide on one
// (company, label) row: ReplaceAutoLabels skips a label already held manually.
// =====================================================================

// AllCompanyLabels returns every company's labels keyed by company id, each
// list sorted for stable output.
func (s *CompanyStore) AllCompanyLabels() (map[int64][]string, error) {
	rows, err := s.db.Query(`SELECT company_id, label FROM company_labels`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]string{}
	for rows.Next() {
		var id int64
		var label string
		if err := rows.Scan(&id, &label); err != nil {
			return nil, err
		}
		out[id] = append(out[id], label)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, ls := range out {
		sort.Strings(ls)
	}
	return out, nil
}

// AllCompanyLabelsBySource returns, per company id, all labels and the manual
// subset (both sorted). One query, so ListCompanies stays cheap.
func (s *CompanyStore) AllCompanyLabelsBySource() (all map[int64][]string, manual map[int64][]string, err error) {
	rows, err := s.db.Query(`SELECT company_id, label, source FROM company_labels`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	all = map[int64][]string{}
	manual = map[int64][]string{}
	for rows.Next() {
		var id int64
		var label, source string
		if err := rows.Scan(&id, &label, &source); err != nil {
			return nil, nil, err
		}
		all[id] = append(all[id], label)
		if source == "manual" {
			manual[id] = append(manual[id], label)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	for _, ls := range all {
		sort.Strings(ls)
	}
	for _, ls := range manual {
		sort.Strings(ls)
	}
	return all, manual, nil
}

// normalizeLabel lowercases and trims a label to a short slug-ish token.
func normalizeLabel(label string) string {
	label = strings.ToLower(strings.TrimSpace(label))
	label = strings.ReplaceAll(label, " ", "-")
	return label
}

// SetCompanyLabel adds (or re-sources) one label on a company. A manual set
// overrides an existing auto row for the same label, so the operator's choice
// is never recomputed away.
func (s *CompanyStore) SetCompanyLabel(companyID int64, label, source string) error {
	label = normalizeLabel(label)
	if label == "" {
		return fmt.Errorf("empty label")
	}
	if source != "auto" && source != "manual" {
		source = "manual"
	}
	_, err := s.db.Exec(`
INSERT INTO company_labels (company_id, label, source)
VALUES ($1, $2, $3)
ON CONFLICT (company_id, label) DO UPDATE SET source = EXCLUDED.source`,
		companyID, label, source)
	return err
}

// DeleteCompanyLabel removes one label from a company (any source).
func (s *CompanyStore) DeleteCompanyLabel(companyID int64, label string) error {
	_, err := s.db.Exec(`DELETE FROM company_labels WHERE company_id = $1 AND label = $2`,
		companyID, normalizeLabel(label))
	return err
}

// ReplaceAutoLabels recomputes every auto label in one transaction: it clears
// all source='auto' rows, then inserts the supplied labels as auto, skipping any
// (company, label) the operator already holds manually. Manual rows are kept.
func (s *CompanyStore) ReplaceAutoLabels(labels map[int64][]string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM company_labels WHERE source = 'auto'`); err != nil {
		return err
	}
	for companyID, ls := range labels {
		for _, label := range ls {
			label = normalizeLabel(label)
			if label == "" {
				continue
			}
			// Keep a manual label as-is; only add auto where none exists.
			if _, err := tx.Exec(`
INSERT INTO company_labels (company_id, label, source)
VALUES ($1, $2, 'auto')
ON CONFLICT (company_id, label) DO NOTHING`, companyID, label); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// CompaniesWithAccount returns the set of company ids that already hold at least
// one stored credential or identity — i.e. an account has been minted.
func (s *CompanyStore) CompaniesWithAccount() (map[int64]bool, error) {
	out := map[int64]bool{}
	for _, q := range []string{
		`SELECT DISTINCT company_id FROM company_credentials`,
		`SELECT DISTINCT company_id FROM company_identities`,
	} {
		rows, err := s.db.Query(q)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			out[id] = true
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return out, nil
}
