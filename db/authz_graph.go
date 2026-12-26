package db

import (
	"database/sql"
	"fmt"
	"strings"
)

// Persistent per-company authorization object-graph: the durable "platform
// memory" a hunt reads instead of re-deriving the app's object model each run
// (see migration 0029). Three layers hold UNDERSTANDING (objects, the endpoints
// that act on them, the concrete id-exemplars each identity owns) and one holds
// COVERAGE (the cross-identity cells already tested). confidence is a one-way
// ratchet to 'observed': only observed edges are "fireable" and may drive an
// expensive cross-identity sweep, so a wrong inferred guess never spawns a fleet
// of false test vectors.

// AuthzStore is the authorization object-graph store.
type AuthzStore struct{ db *DB }

// Authz returns the authorization object-graph store.
func (d *DB) Authz() *AuthzStore { return &AuthzStore{db: d} }

// AuthzObject is one owned object type the app exposes.
type AuthzObject struct {
	ID         int64  `json:"id"`
	CompanyID  int64  `json:"company_id"`
	ObjectType string `json:"object_type"`
	IDParam    string `json:"id_param,omitempty"`
	IDStyle    string `json:"id_style,omitempty"`
	Note       string `json:"note,omitempty"`
	Confidence string `json:"confidence"`
	Source     string `json:"source"`
}

// AuthzEndpoint is one endpoint that reads/mutates an object by id.
type AuthzEndpoint struct {
	ID           int64  `json:"id"`
	CompanyID    int64  `json:"company_id"`
	ObjectID     int64  `json:"object_id"`
	Method       string `json:"method"`
	PathTemplate string `json:"path_template"`
	Operation    string `json:"operation"`
	AssetID      int64  `json:"asset_id,omitempty"`
	Confidence   string `json:"confidence"`
	Note         string `json:"note,omitempty"`
	Source       string `json:"source"`
}

// AuthzOwnership is a concrete id-exemplar one identity owns.
type AuthzOwnership struct {
	ID           int64  `json:"id"`
	CompanyID    int64  `json:"company_id"`
	ObjectID     int64  `json:"object_id"`
	IdentityName string `json:"identity_name"`
	ObjectRef    string `json:"object_ref"`
	Confidence   string `json:"confidence"`
	Note         string `json:"note,omitempty"`
	Source       string `json:"source"`
}

// AuthzCell is one tested cross-identity cell (coverage).
type AuthzCell struct {
	CompanyID      int64  `json:"company_id"`
	EndpointID     int64  `json:"endpoint_id"`
	ActorIdentity  string `json:"actor_identity"`
	TargetRef      string `json:"target_ref"`
	TargetIdentity string `json:"target_identity,omitempty"`
	Outcome        string `json:"outcome"`
	TaskID         int64  `json:"task_id,omitempty"`
	FindingID      int64  `json:"finding_id,omitempty"`
	Evidence       string `json:"evidence,omitempty"`
	Note           string `json:"note,omitempty"`
}

// UntestedCell is a cross-identity test vector the graph can generate but has not
// yet covered: actor (an identity owning the same object type) acting on target's
// concrete object_ref through endpoint, not present in authz_cells. Fireable means
// both the endpoint and the target's ownership are observed (safe to sweep).
type UntestedCell struct {
	ObjectType   string `json:"object_type"`
	EndpointID   int64  `json:"endpoint_id"`
	Method       string `json:"method"`
	PathTemplate string `json:"path_template"`
	Operation    string `json:"operation"`
	Actor        string `json:"actor"`
	Target       string `json:"target"`
	TargetRef    string `json:"target_ref"`
	AssetID      int64  `json:"asset_id,omitempty"`
	Fireable     bool   `json:"fireable"`
}

// GraphSummary is the compact counts the planner reads to gauge the platform model.
type GraphSummary struct {
	Objects      int `json:"objects"`
	Endpoints    int `json:"endpoints"`
	Ownerships   int `json:"ownerships"`
	CellsTested  int `json:"cells_tested"`
	CellsExposed int `json:"cells_exposed"`
}

const (
	confObserved = "observed"
	confInferred = "inferred"
)

func defConfidence(c, fallback string) string {
	switch c {
	case confObserved, confInferred:
		return c
	}
	return fallback
}

func defSource(s string) string {
	switch s {
	case "worker", "planner", "operator":
		return s
	}
	return "worker"
}

func defIDStyle(s string) string {
	switch s {
	case "numeric", "uuid", "slug", "signed", "composite", "unknown":
		return s
	}
	return "unknown"
}

func defOperation(o string) string {
	switch o {
	case "read", "write", "delete", "list", "create":
		return o
	}
	return "read"
}

// ValidCellOutcome reports whether o is one of the four cell outcomes.
func ValidCellOutcome(o string) bool {
	switch o {
	case "exposed", "blocked", "inconclusive", "error":
		return true
	}
	return false
}

// UpsertObject inserts or updates an object type for a company and returns its id.
// Confidence only ratchets up to observed; a non-empty id_param/id_style/note
// overwrites, an empty one is kept.
func (s *AuthzStore) UpsertObject(o AuthzObject) (int64, error) {
	o.ObjectType = strings.ToLower(strings.TrimSpace(o.ObjectType))
	o.IDParam = strings.TrimSpace(o.IDParam)
	o.Note = strings.TrimSpace(o.Note)
	if o.CompanyID <= 0 || o.ObjectType == "" {
		return 0, fmt.Errorf("company_id and object_type are required")
	}
	o.Confidence, o.Source, o.IDStyle = defConfidence(o.Confidence, confInferred), defSource(o.Source), defIDStyle(o.IDStyle)
	var id int64
	err := s.db.QueryRow(`INSERT INTO authz_objects(company_id, object_type, id_param, id_style, note, confidence, source)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (company_id, object_type) DO UPDATE SET
  id_param   = CASE WHEN EXCLUDED.id_param <> '' THEN EXCLUDED.id_param ELSE authz_objects.id_param END,
  id_style   = CASE WHEN EXCLUDED.id_style <> 'unknown' THEN EXCLUDED.id_style ELSE authz_objects.id_style END,
  note       = CASE WHEN EXCLUDED.note <> '' THEN EXCLUDED.note ELSE authz_objects.note END,
  confidence = CASE WHEN EXCLUDED.confidence = 'observed' THEN 'observed' ELSE authz_objects.confidence END,
  source     = EXCLUDED.source,
  last_seen  = now()
RETURNING id`, o.CompanyID, o.ObjectType, o.IDParam, o.IDStyle, o.Note, o.Confidence, o.Source).Scan(&id)
	return id, err
}

// UpsertEndpoint inserts or updates an endpoint acting on an object and returns its id.
func (s *AuthzStore) UpsertEndpoint(e AuthzEndpoint) (int64, error) {
	e.Method = strings.ToUpper(strings.TrimSpace(e.Method))
	e.PathTemplate = strings.TrimSpace(e.PathTemplate)
	e.Note = strings.TrimSpace(e.Note)
	if e.Method == "" {
		e.Method = "GET"
	}
	if e.CompanyID <= 0 || e.ObjectID <= 0 || e.PathTemplate == "" {
		return 0, fmt.Errorf("company_id, object_id and path_template are required")
	}
	e.Operation, e.Confidence, e.Source = defOperation(e.Operation), defConfidence(e.Confidence, confInferred), defSource(e.Source)
	var id int64
	err := s.db.QueryRow(`INSERT INTO authz_object_endpoints(company_id, object_id, method, path_template, operation, asset_id, confidence, note, source)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (company_id, object_id, method, path_template, operation) DO UPDATE SET
  asset_id   = COALESCE(NULLIF(EXCLUDED.asset_id,0), authz_object_endpoints.asset_id),
  note       = CASE WHEN EXCLUDED.note <> '' THEN EXCLUDED.note ELSE authz_object_endpoints.note END,
  confidence = CASE WHEN EXCLUDED.confidence = 'observed' THEN 'observed' ELSE authz_object_endpoints.confidence END,
  source     = EXCLUDED.source,
  last_seen  = now()
RETURNING id`, e.CompanyID, e.ObjectID, e.Method, e.PathTemplate, e.Operation, nullID(e.AssetID), e.Confidence, e.Note, e.Source).Scan(&id)
	return id, err
}

// RecordOwnership inserts or updates a concrete id-exemplar an identity owns and
// returns its id.
func (s *AuthzStore) RecordOwnership(o AuthzOwnership) (int64, error) {
	o.IdentityName = strings.TrimSpace(o.IdentityName)
	o.ObjectRef = strings.TrimSpace(o.ObjectRef)
	o.Note = strings.TrimSpace(o.Note)
	if o.CompanyID <= 0 || o.ObjectID <= 0 || o.IdentityName == "" || o.ObjectRef == "" {
		return 0, fmt.Errorf("company_id, object_id, identity_name and object_ref are required")
	}
	o.Confidence, o.Source = defConfidence(o.Confidence, confObserved), defSource(o.Source)
	var id int64
	err := s.db.QueryRow(`INSERT INTO authz_ownership(company_id, object_id, identity_name, object_ref, confidence, note, source)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (company_id, object_id, identity_name, object_ref) DO UPDATE SET
  confidence = CASE WHEN EXCLUDED.confidence = 'observed' THEN 'observed' ELSE authz_ownership.confidence END,
  note       = CASE WHEN EXCLUDED.note <> '' THEN EXCLUDED.note ELSE authz_ownership.note END,
  source     = EXCLUDED.source,
  last_seen  = now()
RETURNING id`, o.CompanyID, o.ObjectID, o.IdentityName, o.ObjectRef, o.Confidence, o.Note, o.Source).Scan(&id)
	return id, err
}

// RecordCell records the outcome of one cross-identity test. object_id is derived
// from the endpoint, so a cell can never point at the wrong object.
func (s *AuthzStore) RecordCell(c AuthzCell) error {
	c.ActorIdentity = strings.TrimSpace(c.ActorIdentity)
	c.TargetRef = strings.TrimSpace(c.TargetRef)
	c.TargetIdentity = strings.TrimSpace(c.TargetIdentity)
	if c.CompanyID <= 0 || c.EndpointID <= 0 || c.ActorIdentity == "" {
		return fmt.Errorf("company_id, endpoint_id and actor_identity are required")
	}
	if !ValidCellOutcome(c.Outcome) {
		return fmt.Errorf("outcome must be one of exposed, blocked, inconclusive, error")
	}
	res := s.db.QueryRow(`INSERT INTO authz_cells(company_id, object_id, endpoint_id, actor_identity, target_ref, target_identity, outcome, task_id, finding_id, evidence, note)
SELECT $1, e.object_id, e.id, $3, $4, $5, $6, $7, $8, $9, $10
FROM authz_object_endpoints e WHERE e.id=$2 AND e.company_id=$1
ON CONFLICT (company_id, endpoint_id, actor_identity, target_ref) DO UPDATE SET
  outcome         = EXCLUDED.outcome,
  target_identity = CASE WHEN EXCLUDED.target_identity <> '' THEN EXCLUDED.target_identity ELSE authz_cells.target_identity END,
  task_id         = COALESCE(NULLIF(EXCLUDED.task_id,0), authz_cells.task_id),
  finding_id      = COALESCE(NULLIF(EXCLUDED.finding_id,0), authz_cells.finding_id),
  evidence        = CASE WHEN EXCLUDED.evidence <> '' THEN EXCLUDED.evidence ELSE authz_cells.evidence END,
  note            = CASE WHEN EXCLUDED.note <> '' THEN EXCLUDED.note ELSE authz_cells.note END,
  tested_at       = now()
RETURNING id`, c.CompanyID, c.EndpointID, c.ActorIdentity, c.TargetRef, c.TargetIdentity, c.Outcome, nullID(c.TaskID), nullID(c.FindingID), c.Evidence, c.Note)
	var id int64
	if err := res.Scan(&id); err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("endpoint %d not found for company %d", c.EndpointID, c.CompanyID)
		}
		return err
	}
	return nil
}

// Objects returns a company's object types, most-confident first.
func (s *AuthzStore) Objects(companyID int64) ([]AuthzObject, error) {
	rows, err := s.db.Query(`SELECT id, company_id, object_type, id_param, id_style, note, confidence, source
FROM authz_objects WHERE company_id=$1 ORDER BY (confidence='observed') DESC, object_type`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuthzObject
	for rows.Next() {
		var o AuthzObject
		if err := rows.Scan(&o.ID, &o.CompanyID, &o.ObjectType, &o.IDParam, &o.IDStyle, &o.Note, &o.Confidence, &o.Source); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// Endpoints returns a company's object endpoints (all objects).
func (s *AuthzStore) Endpoints(companyID int64) ([]AuthzEndpoint, error) {
	rows, err := s.db.Query(`SELECT id, company_id, object_id, method, path_template, operation, COALESCE(asset_id,0), confidence, note, source
FROM authz_object_endpoints WHERE company_id=$1 ORDER BY object_id, path_template, method`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuthzEndpoint
	for rows.Next() {
		var e AuthzEndpoint
		if err := rows.Scan(&e.ID, &e.CompanyID, &e.ObjectID, &e.Method, &e.PathTemplate, &e.Operation, &e.AssetID, &e.Confidence, &e.Note, &e.Source); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Ownerships returns a company's recorded id-exemplars.
func (s *AuthzStore) Ownerships(companyID int64) ([]AuthzOwnership, error) {
	rows, err := s.db.Query(`SELECT id, company_id, object_id, identity_name, object_ref, confidence, note, source
FROM authz_ownership WHERE company_id=$1 ORDER BY object_id, identity_name`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuthzOwnership
	for rows.Next() {
		var o AuthzOwnership
		if err := rows.Scan(&o.ID, &o.CompanyID, &o.ObjectID, &o.IdentityName, &o.ObjectRef, &o.Confidence, &o.Note, &o.Source); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// UntestedCells generates the cross-identity test vectors the graph implies but
// has not yet covered: for each id-addressed endpoint of an object, every (actor,
// target) pair of distinct identities that own an exemplar of that object, whose
// (endpoint, actor, target_ref) cell is not yet in authz_cells. Fireable cells
// (observed endpoint AND observed target ownership) come first.
func (s *AuthzStore) UntestedCells(companyID int64, limit int) ([]UntestedCell, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT DISTINCT o.object_type, e.id, e.method, e.path_template, e.operation,
       own_a.identity_name AS actor, own_b.identity_name AS target, own_b.object_ref AS target_ref,
       COALESCE(e.asset_id,0) AS asset_id,
       (e.confidence='observed' AND own_b.confidence='observed') AS fireable
FROM authz_objects o
JOIN authz_object_endpoints e ON e.object_id=o.id
JOIN authz_ownership own_b ON own_b.object_id=o.id
JOIN authz_ownership own_a ON own_a.object_id=o.id AND own_a.identity_name <> own_b.identity_name
WHERE o.company_id=$1
  AND e.operation IN ('read','write','delete')
  AND NOT EXISTS (
    SELECT 1 FROM authz_cells c
    WHERE c.endpoint_id=e.id AND c.actor_identity=own_a.identity_name AND c.target_ref=own_b.object_ref
  )
ORDER BY fireable DESC, o.object_type, e.path_template, e.method
LIMIT $2`, companyID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UntestedCell
	for rows.Next() {
		var c UntestedCell
		if err := rows.Scan(&c.ObjectType, &c.EndpointID, &c.Method, &c.PathTemplate, &c.Operation, &c.Actor, &c.Target, &c.TargetRef, &c.AssetID, &c.Fireable); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Summary returns the compact counts for a company's object-graph.
func (s *AuthzStore) Summary(companyID int64) (GraphSummary, error) {
	var g GraphSummary
	err := s.db.QueryRow(`SELECT
  (SELECT count(*) FROM authz_objects WHERE company_id=$1),
  (SELECT count(*) FROM authz_object_endpoints WHERE company_id=$1),
  (SELECT count(*) FROM authz_ownership WHERE company_id=$1),
  (SELECT count(*) FROM authz_cells WHERE company_id=$1),
  (SELECT count(*) FROM authz_cells WHERE company_id=$1 AND outcome='exposed')`, companyID).
		Scan(&g.Objects, &g.Endpoints, &g.Ownerships, &g.CellsTested, &g.CellsExposed)
	return g, err
}
