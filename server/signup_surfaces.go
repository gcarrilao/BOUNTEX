package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// Signup-surface API: a program's self-serve register URLs as per-surface assets.
// The operator can flag a surface not-capturable (e.g. it bounced to federated
// SSO) so it stops counting toward the program's "login" worth signal, or
// re-enable it. All behind requireAuth like the rest of /api.

// GET /api/companies/{id}/surfaces[?capturable=true] — list a program's signup
// surfaces. With ?capturable=true, flagged surfaces are omitted.
func (s *Server) listCompanySurfaces(w http.ResponseWriter, r *http.Request) {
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
	capturableOnly := r.URL.Query().Get("capturable") == "true"
	surfaces, err := cs.ListSignupSurfaces(id, capturableOnly)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"surfaces": surfaces})
}

// POST /api/companies/{id}/surfaces/flag {url, reason} — flag a surface
// not-capturable. reason defaults to "manual".
func (s *Server) flagCompanySurface(w http.ResponseWriter, r *http.Request) {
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
		URL    string `json:"url"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if strings.TrimSpace(req.URL) == "" {
		writeErr(w, 400, "url required")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "manual"
	}
	if err := cs.FlagSignupSurface(id, req.URL, reason); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/companies/{id}/surfaces/unflag {url} — re-enable a surface.
func (s *Server) unflagCompanySurface(w http.ResponseWriter, r *http.Request) {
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
		URL string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if strings.TrimSpace(req.URL) == "" {
		writeErr(w, 400, "url required")
		return
	}
	if err := cs.UnflagSignupSurface(id, req.URL); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
