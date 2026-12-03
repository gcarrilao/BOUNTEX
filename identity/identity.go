// Package identity is the application-context identity layer (P0b, see
// specs/P0-identities.md + docs/app-context-layer.md). It turns the sealed,
// role-bearing identities stored by db (db.Identity) into actions: sending a
// request AS an identity (carrying only its own cookie/bearer/headers),
// checking whether an identity is still logged in, and deriving its principal
// (de-facto role).
//
// Design principle — additive, never limiting: the identity layer declares what
// it needs from the engine as small interfaces (Sender, Store) and never
// dictates transport. A stale identity is a signal to refresh (P2), never a veto
// on action. Absent identities, callers act exactly as before.
package identity

import (
	"context"

	"github.com/Autumn-27/artex/db"
)

// Request is the minimal outgoing-request shape the identity layer needs. The
// adapter that implements Sender maps this onto ARTEX's traffic engine and adds
// the identity's sealed parts on top of Headers.
type Request struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    []byte
}

// Response is the minimal captured-response shape the identity layer needs.
type Response struct {
	Status int
	// Headers are the response headers (name -> first value), for callers that
	// need content-type or redirect location.
	Headers map[string]string
	Body    string
	// Truncated reports that the body exceeded the replay limit and was cut.
	Truncated bool
	// ExchangeID is the capture id of exactly this send (returned by the proxy,
	// not guessed); "" when the send was not recorded.
	ExchangeID string
}

// Sender issues a request AS an identity: it injects only that identity's sealed
// parts (cookie/bearer/headers), scope-checks the URL, sends through the capture
// proxy, and returns the captured response. Implemented by the traffic adapter.
type Sender interface {
	SendAs(ctx context.Context, ident db.Identity, req Request) (Response, error)
}

// Store is the subset of db.ExplorationStore the identity service needs. Keeping
// it an interface lets the service be unit-tested without a database.
type Store interface {
	Identity(taskID int64, name string) (db.Identity, error)
	SetIdentityLive(taskID int64, name string, live bool) error
}

// Service runs identity lifecycle actions over a Store + Sender.
type Service struct {
	Store  Store
	Sender Sender
}

// Check runs the identity's auth_check (one scope-guarded GET as the identity)
// and records the liveness verdict. An identity with no auth_check is left as-is.
// A stale verdict is returned, never raised as an error: it is a signal for P2
// to refresh the session, never a veto on further action.
func (s *Service) Check(ctx context.Context, taskID int64, name string) (bool, error) {
	ident, err := s.Store.Identity(taskID, name)
	if err != nil {
		return false, err
	}
	if ident.AuthCheck == nil || ident.AuthCheck.URL == "" {
		return ident.Live, nil
	}
	resp, err := s.Sender.SendAs(ctx, ident, Request{Method: "GET", URL: ident.AuthCheck.URL})
	if err != nil {
		return false, err
	}
	live := JudgeAuthCheck(*ident.AuthCheck, resp.Status, resp.Body)
	if err := s.Store.SetIdentityLive(taskID, name, live); err != nil {
		return live, err
	}
	return live, nil
}
