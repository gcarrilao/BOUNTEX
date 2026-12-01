package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Identity is a sealed, role-bearing projection of a test account (P0 of the
// application-context layer, docs/app-context-layer.md + specs/P0-identities.md).
//
// Unlike TaskCredential (a flat username/password), an identity carries the
// session material used to act AS that account — cookie / bearer / extra headers
// — plus its principal (de-facto role) and an optional auth_check used to probe
// liveness. Parts are secret: sealed at rest (secrets.go, colIdentityParts) and
// never surfaced to the model except through a confirm-gated reveal. Host scopes
// the identity to one origin so a send as it never leaks its cookies cross-origin.
type Identity struct {
	ID            int64         `json:"id"`
	TaskID        int64         `json:"task_id"`
	Name          string        `json:"name"` // role handle: "owner" | "attacker" | "anon" | ...
	Host          string        `json:"host"` // scheme://host[:port]
	Live          bool          `json:"live"`
	Parts         IdentityParts `json:"parts"`
	PrincipalKind string        `json:"principal_kind,omitempty"` // "" | "jwt_claim" | "probe"
	PrincipalKey  string        `json:"principal_key,omitempty"`  // decoded role/subject (the pin)
	AuthCheck     *AuthCheck    `json:"auth_check,omitempty"`
	CredentialID  *int64        `json:"credential_id,omitempty"` // account it was minted from
	Source        string        `json:"source"`                  // "user" | "agent"
	Note          string        `json:"note,omitempty"`
	LastSeen      *time.Time    `json:"last_seen,omitempty"`
	CreatedAt     time.Time     `json:"created_at"`
	UpdatedAt     time.Time     `json:"updated_at"`
}

// IdentityParts is the sealed session material a send "as" this identity carries.
type IdentityParts struct {
	Cookie  string            `json:"cookie,omitempty"`
	Bearer  string            `json:"bearer,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// AuthCheck is how identity_check decides whether the identity is still logged
// in: one scope-guarded GET of URL, judged by HTTP Status (if set) and/or a
// substring Expr expected in the response body.
type AuthCheck struct {
	URL    string `json:"url"`
	Status int    `json:"status,omitempty"`
	Expr   string `json:"expr,omitempty"`
}

// IdentityInput validates and normalizes one upsert. Name and host are required;
// an unknown principal_kind is cleared; source defaults to "user".
type IdentityInput struct {
	Name          string
	Host          string
	Parts         IdentityParts
	PrincipalKind string
	PrincipalKey  string
	AuthCheck     *AuthCheck
	CredentialID  *int64
	Source        string
	Note          string
}

var ErrIdentityInvalid = errors.New("identity name and host are required")

func (in IdentityInput) normalize() (IdentityInput, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Host = strings.TrimRight(strings.TrimSpace(in.Host), "/")
	in.PrincipalKey = strings.TrimSpace(in.PrincipalKey)
	in.Note = strings.TrimSpace(in.Note)
	switch in.PrincipalKind {
	case "jwt_claim", "probe":
	default:
		in.PrincipalKind = ""
	}
	if in.Source != "agent" {
		in.Source = "user"
	}
	if in.Name == "" || in.Host == "" {
		return in, ErrIdentityInvalid
	}
	return in, nil
}

// identityCols is the column list, in struct-scan order, shared by every read.
const identityCols = `id, task_id, name, host, live, parts, principal_kind, principal_key, auth_check, credential_id, source, note, last_seen, created_at, updated_at`

// identityRow is satisfied by both *sql.Row and *sql.Rows.
type identityRow interface{ Scan(dest ...any) error }

// scanIdentity reads one row (in identityCols order) and opens the sealed parts.
func scanIdentity(r identityRow) (Identity, error) {
	var id Identity
	var parts, authJSON string
	var cred sql.NullInt64
	var last sql.NullTime
	if err := r.Scan(&id.ID, &id.TaskID, &id.Name, &id.Host, &id.Live, &parts,
		&id.PrincipalKind, &id.PrincipalKey, &authJSON, &cred, &id.Source, &id.Note,
		&last, &id.CreatedAt, &id.UpdatedAt); err != nil {
		return Identity{}, err
	}
	open, err := openSecret(colIdentityParts, parts)
	if err != nil {
		return Identity{}, err
	}
	if open != "" {
		if err := json.Unmarshal([]byte(open), &id.Parts); err != nil {
			return Identity{}, err
		}
	}
	if authJSON != "" {
		var ac AuthCheck
		if json.Unmarshal([]byte(authJSON), &ac) == nil {
			id.AuthCheck = &ac
		}
	}
	if cred.Valid {
		v := cred.Int64
		id.CredentialID = &v
	}
	if last.Valid {
		t := last.Time
		id.LastSeen = &t
	}
	return id, nil
}

// UpsertIdentity inserts or updates the (task, name) identity, sealing parts. An
// empty note on update keeps the existing note; a nil credential_id keeps the
// existing link.
func (d *DB) UpsertIdentity(taskID int64, in IdentityInput) (Identity, error) {
	in, err := in.normalize()
	if err != nil {
		return Identity{}, err
	}
	partsJSON, err := json.Marshal(in.Parts)
	if err != nil {
		return Identity{}, err
	}
	sealed, err := sealSecret(colIdentityParts, string(partsJSON))
	if err != nil {
		return Identity{}, err
	}
	var authJSON string
	if in.AuthCheck != nil {
		b, err := json.Marshal(in.AuthCheck)
		if err != nil {
			return Identity{}, err
		}
		authJSON = string(b)
	}
	return scanIdentity(d.QueryRow(`
		INSERT INTO identities (task_id, name, host, parts, principal_kind, principal_key, auth_check, credential_id, source, note)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (task_id, name) DO UPDATE
		SET host           = EXCLUDED.host,
		    parts          = EXCLUDED.parts,
		    principal_kind = EXCLUDED.principal_kind,
		    principal_key  = EXCLUDED.principal_key,
		    auth_check     = EXCLUDED.auth_check,
		    credential_id  = COALESCE(EXCLUDED.credential_id, identities.credential_id),
		    source         = EXCLUDED.source,
		    note           = CASE WHEN EXCLUDED.note = '' THEN identities.note ELSE EXCLUDED.note END,
		    updated_at     = now()
		RETURNING `+identityCols,
		taskID, in.Name, in.Host, sealed, in.PrincipalKind, in.PrincipalKey, authJSON, in.CredentialID, in.Source, in.Note))
}

// Identities lists a task's identities, oldest first, with parts decrypted.
func (d *DB) Identities(taskID int64) ([]Identity, error) {
	rows, err := d.Query(`SELECT `+identityCols+` FROM identities WHERE task_id = $1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Identity
	for rows.Next() {
		id, err := scanIdentity(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// Identity returns one identity by (task, name); sql.ErrNoRows if absent.
func (d *DB) Identity(taskID int64, name string) (Identity, error) {
	return scanIdentity(d.QueryRow(`SELECT `+identityCols+` FROM identities WHERE task_id = $1 AND name = $2`,
		taskID, strings.TrimSpace(name)))
}

// SetIdentityLive records the liveness verdict of identity_check; last_seen is
// bumped only when the identity is live.
func (d *DB) SetIdentityLive(taskID int64, name string, live bool) error {
	tag, err := d.Exec(`UPDATE identities
		SET live = $3,
		    last_seen = CASE WHEN $3 THEN now() ELSE last_seen END,
		    updated_at = now()
		WHERE task_id = $1 AND name = $2`, taskID, strings.TrimSpace(name), live)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return errors.New("identity not found")
	}
	return nil
}

// DeleteIdentity removes one identity; taskID scopes the delete so a stale
// request cannot cross tasks.
func (d *DB) DeleteIdentity(taskID, id int64) error {
	tag, err := d.Exec(`DELETE FROM identities WHERE id = $1 AND task_id = $2`, id, taskID)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return errors.New("identity not found")
	}
	return nil
}

// Thin wrappers on ExplorationStore: the ToolSet already holds the task's
// exploration store, so identity tools need no extra wiring (mirrors the
// task_credentials wrappers).

func (s *ExplorationStore) UpsertIdentity(taskID int64, in IdentityInput) (Identity, error) {
	return s.db.UpsertIdentity(taskID, in)
}

func (s *ExplorationStore) Identities(taskID int64) ([]Identity, error) {
	return s.db.Identities(taskID)
}

func (s *ExplorationStore) Identity(taskID int64, name string) (Identity, error) {
	return s.db.Identity(taskID, name)
}

func (s *ExplorationStore) SetIdentityLive(taskID int64, name string, live bool) error {
	return s.db.SetIdentityLive(taskID, name, live)
}

func (s *ExplorationStore) DeleteIdentity(taskID, id int64) error {
	return s.db.DeleteIdentity(taskID, id)
}
