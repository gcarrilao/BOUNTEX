package traffic

import (
	"database/sql"
	"errors"
)

// FeedExchange is one recorded exchange as a consumer of the record feed reads
// it: enough of the request to parse what it called, and who sent it.
type FeedExchange struct {
	Rowid    int64
	ID       string
	Task     string // exchanges.task_id: "<n>", "program:<n>" or ""
	Actor    string // identity it was sent as, "" when none was injected
	Method   string
	URL      string
	Status   int
	ReqHead  string // request line and headers
	RespHead string // status line and headers
	ReqBody  []byte // up to feedMaxBody
}

// feedMaxBody is the most of a request body the feed returns.
const feedMaxBody = 1 << 20

// ExchangesAfter returns up to limit exchanges recorded after rowid, oldest
// first. Rowids only grow, so a consumer that keeps the last one it handled
// (FeedCursor/SetFeedCursor) sees every exchange once, the old ones included.
func (t *Traffic) ExchangesAfter(rowid int64, limit int) ([]FeedExchange, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := t.db.Query(`SELECT e.rowid, e.id, e.task_id, e.actor, e.method, e.url, e.status,
       COALESCE(b.req_head,''), COALESCE(b.resp_head,''), b.req_body, b.req_blob, e.req_len
FROM exchanges e LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE e.rowid > ? ORDER BY e.rowid LIMIT ?`, rowid, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FeedExchange
	for rows.Next() {
		var x FeedExchange
		var blob sql.NullString
		var reqLen sql.NullInt64
		var status sql.NullInt64
		if err := rows.Scan(&x.Rowid, &x.ID, &x.Task, &x.Actor, &x.Method, &x.URL, &status,
			&x.ReqHead, &x.RespHead, &x.ReqBody, &blob, &reqLen); err != nil {
			return nil, err
		}
		x.Status = int(status.Int64)
		if blob.Valid && blob.String != "" {
			if data, _, err := t.BlobRange(blob.String, 0, feedMaxBody); err == nil {
				x.ReqBody = data
			}
		}
		if len(x.ReqBody) > feedMaxBody {
			x.ReqBody = x.ReqBody[:feedMaxBody]
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// FeedCursor returns the last rowid the named consumer handled (0 = none).
func (t *Traffic) FeedCursor(name string) (int64, error) {
	var v int64
	err := t.db.QueryRow(`SELECT last_rowid FROM feed_cursors WHERE name=?`, name).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return v, err
}

// SetFeedCursor records the last rowid the named consumer handled.
func (t *Traffic) SetFeedCursor(name string, rowid int64) error {
	_, err := t.db.Exec(`INSERT INTO feed_cursors(name,last_rowid) VALUES(?,?)
ON CONFLICT(name) DO UPDATE SET last_rowid=excluded.last_rowid`, name, rowid)
	return err
}
