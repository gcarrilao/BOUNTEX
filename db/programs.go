package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// A program is a company seen as what tasks are launched from: a bug bounty
// program or a pentest engagement. Its in-scope assets are company_scope; the
// rest lives here (see schema.sql "Programs").

// ProgramRules is what every task of the program must respect. OOSVulns are
// vulnerability classes the program does not accept; Rules are program rules
// ("do not complete payments", "max 5 req/s"); Headers are added by the
// recording proxy to every in-scope request of the program's tasks; Notes is
// context for the agents (what the app is, roles, where to sign up).
type ProgramRules struct {
	OOSVulns []string          `json:"oos_vulns"`
	Rules    []string          `json:"rules"`
	Headers  map[string]string `json:"headers"`
	Notes    string            `json:"notes"`
}

func (r ProgramRules) normalize() ProgramRules {
	clean := func(in []string) []string {
		out := []string{}
		seen := map[string]bool{}
		for _, s := range in {
			s = strings.TrimSpace(s)
			if s != "" && !seen[strings.ToLower(s)] {
				seen[strings.ToLower(s)] = true
				out = append(out, s)
			}
		}
		return out
	}
	r.OOSVulns, r.Rules = clean(r.OOSVulns), clean(r.Rules)
	h := map[string]string{}
	for k, v := range r.Headers {
		if k = strings.TrimSpace(k); k != "" && !strings.ContainsAny(k, ": \r\n") && !strings.ContainsAny(v, "\r\n") {
			h[k] = strings.TrimSpace(v)
		}
	}
	r.Headers = h
	r.Notes = strings.TrimSpace(r.Notes)
	return r
}

// ProgramRules returns the program's rules (zero value when never set).
func (d *DB) ProgramRules(companyID int64) (ProgramRules, error) {
	var raw string
	err := d.QueryRow(`SELECT rules FROM company_rules WHERE company_id = $1`, companyID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ProgramRules{}.normalize(), nil
	}
	if err != nil {
		return ProgramRules{}, err
	}
	var r ProgramRules
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return ProgramRules{}, err
	}
	return r.normalize(), nil
}

// SetProgramRules replaces the program's rules.
func (d *DB) SetProgramRules(companyID int64, r ProgramRules) (ProgramRules, error) {
	r = r.normalize()
	b, err := json.Marshal(r)
	if err != nil {
		return r, err
	}
	_, err = d.Exec(`INSERT INTO company_rules (company_id, rules) VALUES ($1, $2)
		ON CONFLICT (company_id) DO UPDATE SET rules = EXCLUDED.rules, updated_at = now()`, companyID, string(b))
	return r, err
}

// ScopeExclusion is one out-of-scope asset of a program.
type ScopeExclusion struct {
	ID     int64  `json:"id"`
	Raw    string `json:"raw"`
	Domain string `json:"domain"`
	Reason string `json:"reason,omitempty"`
}

// AddScopeExclusions records out-of-scope assets. Entries that are not a host
// (an app id, "International versions of x") are returned as invalid: the
// egress can only enforce hosts.
func (d *DB) AddScopeExclusions(companyID int64, raws []string, reason string) (added int, invalid []string, err error) {
	for _, raw := range raws {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		host, _, herr := scopeHostname(raw)
		if herr != nil || !strings.Contains(host, ".") || looksLikeIPAddress(host) {
			invalid = append(invalid, raw)
			continue
		}
		res, err := d.Exec(`INSERT INTO company_scope_exclusions (company_id, raw, domain, reason) VALUES ($1, $2, $3, $4)
			ON CONFLICT (company_id, domain) DO NOTHING`, companyID, raw, DomainKey(host), reason)
		if err != nil {
			return added, invalid, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			added++
		}
	}
	return added, invalid, nil
}

// ScopeExclusions lists a program's out-of-scope assets.
func (d *DB) ScopeExclusions(companyID int64) ([]ScopeExclusion, error) {
	rows, err := d.Query(`SELECT id, raw, domain, reason FROM company_scope_exclusions WHERE company_id = $1 ORDER BY domain`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScopeExclusion{}
	for rows.Next() {
		var e ScopeExclusion
		if err := rows.Scan(&e.ID, &e.Raw, &e.Domain, &e.Reason); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteScopeExclusion removes one out-of-scope entry of the program.
func (d *DB) DeleteScopeExclusion(companyID, id int64) error {
	res, err := d.Exec(`DELETE FROM company_scope_exclusions WHERE company_id = $1 AND id = $2`, companyID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("exclusion %d not found", id)
	}
	return nil
}

// ProgramCredential is a program test account.
type ProgramCredential struct {
	ID        int64     `json:"id"`
	CompanyID int64     `json:"company_id"`
	Domain    string    `json:"domain"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// UpsertProgramCredential inserts or updates the (program, domain, username) account.
func (d *DB) UpsertProgramCredential(companyID int64, domain, username, password, note string) (ProgramCredential, error) {
	in, err := TaskCredentialInput{Domain: domain, Username: username, Password: password, Note: note, Source: "user"}.normalize()
	if err != nil {
		return ProgramCredential{}, err
	}
	pass, err := sealSecret(colCompanyCredPass, in.Password)
	if err != nil {
		return ProgramCredential{}, err
	}
	var c ProgramCredential
	err = d.QueryRow(`
		INSERT INTO company_credentials (company_id, domain, username, password, note)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (company_id, domain, username) DO UPDATE
		SET password = CASE WHEN $6 THEN company_credentials.password ELSE EXCLUDED.password END,
		    note = CASE WHEN EXCLUDED.note = '' THEN company_credentials.note ELSE EXCLUDED.note END,
		    updated_at = now()
		RETURNING id, company_id, domain, username, note, created_at, updated_at`,
		companyID, in.Domain, in.Username, pass, in.Note, in.Password == "").
		Scan(&c.ID, &c.CompanyID, &c.Domain, &c.Username, &c.Note, &c.CreatedAt, &c.UpdatedAt)
	c.Password = in.Password
	return c, err
}

// ProgramCredentials lists a program's accounts with passwords opened.
func (d *DB) ProgramCredentials(companyID int64) ([]ProgramCredential, error) {
	rows, err := d.Query(`SELECT id, company_id, domain, username, password, note, created_at, updated_at
		FROM company_credentials WHERE company_id = $1 ORDER BY id`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProgramCredential{}
	for rows.Next() {
		var c ProgramCredential
		if err := rows.Scan(&c.ID, &c.CompanyID, &c.Domain, &c.Username, &c.Password, &c.Note, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		if c.Password, err = openSecret(colCompanyCredPass, c.Password); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteProgramCredential removes one program account (its identity stays,
// unlinked).
func (d *DB) DeleteProgramCredential(companyID, id int64) error {
	res, err := d.Exec(`DELETE FROM company_credentials WHERE company_id = $1 AND id = $2`, companyID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("account %d not found", id)
	}
	return nil
}

// ProgramIdentity is a session the operator recorded for the program.
type ProgramIdentity struct {
	ID           int64         `json:"id"`
	CompanyID    int64         `json:"company_id"`
	Name         string        `json:"name"`
	Host         string        `json:"host"`
	Parts        IdentityParts `json:"parts"`
	CredentialID *int64        `json:"credential_id,omitempty"`
	Note         string        `json:"note,omitempty"`
	UpdatedAt    time.Time     `json:"updated_at"`
}

// UpsertProgramIdentity inserts or replaces the (program, name) session.
func (d *DB) UpsertProgramIdentity(companyID int64, id ProgramIdentity) (ProgramIdentity, error) {
	id.Name, id.Host = strings.TrimSpace(id.Name), strings.TrimRight(strings.TrimSpace(id.Host), "/")
	if id.Name == "" || id.Host == "" {
		return id, ErrIdentityInvalid
	}
	b, err := json.Marshal(id.Parts)
	if err != nil {
		return id, err
	}
	sealed, err := sealSecret(colCompanyIdentityParts, string(b))
	if err != nil {
		return id, err
	}
	err = d.QueryRow(`
		INSERT INTO company_identities (company_id, name, host, parts, credential_id, note)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (company_id, name) DO UPDATE
		SET host = EXCLUDED.host, parts = EXCLUDED.parts,
		    credential_id = COALESCE(EXCLUDED.credential_id, company_identities.credential_id),
		    note = CASE WHEN EXCLUDED.note = '' THEN company_identities.note ELSE EXCLUDED.note END,
		    updated_at = now()
		RETURNING id, credential_id, updated_at`,
		companyID, id.Name, id.Host, sealed, id.CredentialID, id.Note).Scan(&id.ID, &id.CredentialID, &id.UpdatedAt)
	id.CompanyID = companyID
	return id, err
}

// ProgramIdentities lists a program's sessions with parts opened.
func (d *DB) ProgramIdentities(companyID int64) ([]ProgramIdentity, error) {
	rows, err := d.Query(`SELECT id, company_id, name, host, parts, credential_id, note, updated_at
		FROM company_identities WHERE company_id = $1 ORDER BY id`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProgramIdentity{}
	for rows.Next() {
		var id ProgramIdentity
		var parts string
		var cred sql.NullInt64
		if err := rows.Scan(&id.ID, &id.CompanyID, &id.Name, &id.Host, &parts, &cred, &id.Note, &id.UpdatedAt); err != nil {
			return nil, err
		}
		open, err := openSecret(colCompanyIdentityParts, parts)
		if err != nil {
			return nil, err
		}
		if open != "" {
			if err := json.Unmarshal([]byte(open), &id.Parts); err != nil {
				return nil, err
			}
		}
		if cred.Valid {
			v := cred.Int64
			id.CredentialID = &v
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ProgramTaskIDs lists the tasks linked to the program (task_scope kind
// company) that have not ended, oldest first.
func (d *DB) ProgramTaskIDs(companyID int64) ([]int64, error) {
	rows, err := d.Query(`SELECT DISTINCT t.id FROM tasks t JOIN task_scope s ON s.task_id = t.id
		WHERE s.kind = 'company' AND s.company_id = $1 AND t.deleted_at IS NULL AND t.archived_at IS NULL
		  AND t.status NOT IN ('done','failed','timeout')`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, rows.Err()
}
