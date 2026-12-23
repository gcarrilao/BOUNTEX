package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// Capture WebView egress recording (server side, phases 0-2).
//
// This file wires the phone Capture app's in-WebView browsing through the SAME
// per-task recording pipeline the sandbox workers use, so the operator's
// login->app journey is recorded (bodies, HTTPS, scoped to a program) and egress
// leaves from the VPS IP. It adds three endpoints, all behind requireAuth (and so
// behind nginx mTLS at :8444):
//
//	GET    /api/capture/ca                 -> the recording MITM's CA public cert
//	POST   /api/capture/session            -> get-or-create a capture task + session
//	DELETE /api/capture/session/{id}       -> close a session
//	GET    /api/capture/tunnel?session=ID  -> a dumb byte bridge WS: phone <-> egress proxy
//
// SAFETY: the capture task is a PASSIVE RECORDER. It is created un-queued and is
// explicitly marked paused, so no scheduler/agent/worker/planner loop ever picks
// it up (see captureRegistry.getOrCreateTask). The only thing that ever runs for
// it is its own egress-proxy container (warmed with a no-op exec) plus the shared
// MITM recorder. Nothing in this file enqueues, admits, revives or starts an agent
// for the capture task.

const (
	// captureProxyWarmTimeoutMS bounds the no-op exec that provisions the egress
	// proxy container. It is intentionally tiny: we only need ensureTask to run.
	captureProxyWarmTimeoutMS = 10_000
	// captureSessionTTL is how long a session may sit untouched before the reaper
	// drops it. A tunnel that is open keeps the session fresh (active > 0).
	captureSessionTTL = 20 * time.Minute
	// captureTaskIdleTTL is how long a capture task may have zero live sessions
	// before the reaper tears down its containers (the task row + recorded
	// traffic are preserved; a later session re-warms the proxy).
	captureTaskIdleTTL = 30 * time.Minute
	// captureReapInterval is the reaper tick.
	captureReapInterval = 2 * time.Minute
)

// captureSession is one phone capture session bound to a company-scoped capture
// task. Several sessions may share one capture task (same program/company).
type captureSession struct {
	id            string
	cid           int64
	credID        int64
	captureTaskID string
	createdAt     time.Time
	lastSeen      time.Time
	active        int // open tunnels using this session
}

// captureTask tracks a long-lived, paused, company-bound recorder task and when
// it was last referenced by a live session.
type captureTask struct {
	taskID   string
	cid      int64
	lastSeen time.Time
}

// captureRegistry is the in-memory session/task registry. It is intentionally not
// persisted: on restart a new capture task would be created for a program on its
// next session (a minor, documented cost). The task row + its recorded traffic
// survive restarts regardless; only the cid->task reuse hint is lost.
type captureRegistry struct {
	s        *Server
	mu       sync.Mutex
	sessions map[string]*captureSession
	byCID    map[int64]*captureTask
}

func newCaptureRegistry(s *Server) *captureRegistry {
	return &captureRegistry{
		s:        s,
		sessions: map[string]*captureSession{},
		byCID:    map[int64]*captureTask{},
	}
}

// captures returns the lazily-initialized registry.
func (s *Server) captures() *captureRegistry {
	if s.captureReg == nil {
		s.captureReg = newCaptureRegistry(s)
	}
	return s.captureReg
}

// --- Phase 0: CA endpoint -------------------------------------------------

// captureCA returns the recording MITM's CA PUBLIC certificate (PEM) that the
// phone must trust to decrypt-and-record HTTPS through the chain. It is non-empty
// ONLY when traffic capture / MITM is on (Manager.ProxyCACertPEM). The CA private
// key never leaves the server. 503 when capture is off so the app surfaces a clear
// "turn on capture" error instead of a silent TLS failure on device.
func (s *Server) captureCA(w http.ResponseWriter, r *http.Request) {
	pem := s.m.ProxyCACertPEM()
	if strings.TrimSpace(pem) == "" {
		writeErr(w, http.StatusServiceUnavailable,
			"traffic capture (MITM) is off: no recording CA exists. Turn on traffic capture in BOUNTEX, then retry.")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(pem))
}

// --- Phase 1: session lifecycle -------------------------------------------

// captureCreateSession is POST /api/capture/session {program, credential_id}. It
// get-or-creates a company-bound paused capture task for the program, warms its
// egress-proxy container (with the recording chain on), and returns a session id
// the phone opens the tunnel with.
func (s *Server) captureCreateSession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Program      string `json:"program"`
		CredentialID int64  `json:"credential_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	cid, ok := trimProgram(req.Program)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid program id")
		return
	}
	if req.CredentialID <= 0 {
		writeErr(w, http.StatusBadRequest, "credential_id is required")
		return
	}
	// The recording chain must be on, or the tunnel would carry un-recorded TLS.
	if strings.TrimSpace(s.m.ProxyCACertPEM()) == "" {
		writeErr(w, http.StatusServiceUnavailable,
			"traffic capture (MITM) is off: cannot record a capture session. Turn on traffic capture, then retry.")
		return
	}
	// A runner must be reachable to provision the egress proxy.
	if s.sandboxClient == nil || s.sandboxMode != sandbox.ModeRequired {
		writeErr(w, http.StatusServiceUnavailable,
			"sandbox runner is not configured (ARTEX_SANDBOX=required); cannot provision a capture egress proxy")
		return
	}
	// Validate the program exists.
	if c, err := s.companyStore().GetCompany(cid); err != nil || c == nil {
		writeErr(w, http.StatusNotFound, "program "+req.Program+" not found")
		return
	}
	// Validate the credential belongs to the program (also the identity the Stop
	// ingest will bind). Reuses the extension's program-identity resolver.
	if _, err := s.programIdentityName(cid, req.CredentialID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	reg := s.captures()
	taskID, err := reg.getOrCreateTask(cid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "capture task: "+err.Error())
		return
	}
	// Warm (or restart) the egress-proxy container with the recording chain on.
	// This provisions ONLY the recorder path; it never starts an agent (see note).
	if err := s.warmCaptureProxy(r.Context(), taskID); err != nil {
		writeErr(w, http.StatusBadGateway, "could not provision capture egress proxy: "+err.Error())
		return
	}

	sess := reg.newSession(cid, req.CredentialID, taskID)
	writeJSON(w, http.StatusOK, map[string]any{
		"session": sess.id,
		"task":    taskID,
		"program": strconv.FormatInt(cid, 10),
		// The phone opens: wss://HOST:8444/api/capture/tunnel?session=<session>
		"tunnel_path": "/api/capture/tunnel?session=" + sess.id,
	})
}

// captureDeleteSession is DELETE /api/capture/session/{id}: mark the session
// closed. The capture task and its recorded traffic are left in place; idle
// reaping tears the containers down later.
func (s *Server) captureDeleteSession(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "missing session id")
		return
	}
	s.captures().closeSession(id)
	writeJSON(w, http.StatusOK, map[string]any{"closed": true})
}

// getOrCreateTask returns the company's long-lived capture task id, creating a
// PAUSED, company-bound task the first time. The task is created un-queued and is
// explicitly paused so no scheduler/agent/worker loop ever selects it
// (reconcileConcurrency only ever starts tasks with queued=true, and skips paused
// ones; nothing here enqueues/admits it).
func (reg *captureRegistry) getOrCreateTask(cid int64) (string, error) {
	reg.mu.Lock()
	if ct := reg.byCID[cid]; ct != nil {
		ct.lastSeen = time.Now()
		reg.mu.Unlock()
		return ct.taskID, nil
	}
	reg.mu.Unlock()

	// Create outside the lock (DB work).
	name := fmt.Sprintf("capture-session (program %d)", cid)
	goal := "Passive WebView capture recorder — do not run agents on this task."
	t, err := reg.s.m.CreateTaskWithOptions(name, goal, db.TaskCreateOptions{
		CompanyIDs: []int64{cid},
	})
	if err != nil {
		return "", err
	}
	// Belt-and-suspenders: persist paused=true so even a future code path that
	// scans tasks skips it. (It is already un-queued, which is what actually
	// keeps the scheduler off it.)
	if tid, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil {
		if err := reg.s.m.pg.SetPaused(tid, true); err != nil {
			log.Printf("[capture] warn: could not persist paused flag on capture task %s: %v", t.ID, err)
		}
	}

	reg.mu.Lock()
	// Another request may have created one concurrently; prefer the existing.
	if ct := reg.byCID[cid]; ct != nil {
		reg.mu.Unlock()
		return ct.taskID, nil
	}
	reg.byCID[cid] = &captureTask{taskID: t.ID, cid: cid, lastSeen: time.Now()}
	reg.mu.Unlock()
	return t.ID, nil
}

// newSession registers a fresh session for a capture task.
func (reg *captureRegistry) newSession(cid, credID int64, taskID string) *captureSession {
	now := time.Now()
	sess := &captureSession{
		id:            newCaptureID(),
		cid:           cid,
		credID:        credID,
		captureTaskID: taskID,
		createdAt:     now,
		lastSeen:      now,
	}
	reg.mu.Lock()
	reg.sessions[sess.id] = sess
	if ct := reg.byCID[cid]; ct != nil {
		ct.lastSeen = now
	}
	reg.mu.Unlock()
	return sess
}

// resolveTask resolves a session id to its capture task id, marks the session
// in-use (so the reaper leaves it alone), and returns a release func to call when
// the tunnel closes.
func (reg *captureRegistry) resolveTask(sessionID string) (taskID string, release func(), ok bool) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	sess := reg.sessions[sessionID]
	if sess == nil {
		return "", nil, false
	}
	now := time.Now()
	sess.lastSeen = now
	sess.active++
	if ct := reg.byCID[sess.cid]; ct != nil {
		ct.lastSeen = now
	}
	tid := sess.captureTaskID
	released := false
	release = func() {
		reg.mu.Lock()
		defer reg.mu.Unlock()
		if released {
			return
		}
		released = true
		if s := reg.sessions[sessionID]; s != nil {
			if s.active > 0 {
				s.active--
			}
			s.lastSeen = time.Now()
		}
	}
	return tid, release, true
}

// closeSession drops a session from the registry (its task is left for reaping).
func (reg *captureRegistry) closeSession(sessionID string) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	delete(reg.sessions, sessionID)
}

// reapLoop periodically drops idle sessions and tears down the containers of
// capture tasks that no live session references. It never deletes the task row or
// its recorded traffic.
func (reg *captureRegistry) reapLoop(ctx context.Context) {
	t := time.NewTicker(captureReapInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			reg.reapOnce(ctx)
		}
	}
}

func (reg *captureRegistry) reapOnce(ctx context.Context) {
	now := time.Now()
	// 1) Drop idle, inactive sessions.
	reg.mu.Lock()
	for id, sess := range reg.sessions {
		if sess.active == 0 && now.Sub(sess.lastSeen) > captureSessionTTL {
			delete(reg.sessions, id)
		}
	}
	// 2) Find capture tasks with no live session and idle beyond the task TTL.
	referenced := map[int64]bool{}
	for _, sess := range reg.sessions {
		referenced[sess.cid] = true
	}
	var tearDown []*captureTask
	for cid, ct := range reg.byCID {
		if !referenced[cid] && now.Sub(ct.lastSeen) > captureTaskIdleTTL {
			tearDown = append(tearDown, ct)
			delete(reg.byCID, cid)
		}
	}
	reg.mu.Unlock()

	// 3) Tear down containers outside the lock. Keep the task row + traffic.
	for _, ct := range tearDown {
		if reg.s.sandboxClient == nil {
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		if _, err := reg.s.sandboxClient.Delete(dctx, ct.taskID); err != nil {
			log.Printf("[capture] reap: tear down capture task %s containers: %v", ct.taskID, err)
		}
		cancel()
	}
}

// warmCaptureProxy provisions (or restarts) the capture task's egress-proxy
// container by sending a no-op exec through the runner. ensureTask (runner side)
// creates the per-task egress proxy with the recording chain on because MITMCA is
// present; the exec itself is a throwaway "/bin/true" and no agent, planner or
// worker loop is ever started for this task — the warm-up and the containers are
// the ONLY things that run.
//
// EGRESS POLICY IS PERMISSIVE for capture (unlike agent tasks): we pass a broad
// public-suffix allow list (capturePermissiveDomains) as the proxy's scope domains
// instead of the program's narrow scope, so the operator's login journey (which
// wanders across CDNs, auth and analytics hosts) is NOT hard-blocked and the MITM
// records all of it. This is set purely via the scope domains handed to THIS task's
// proxy; agent tasks keep building their narrow scope from taskSandboxRunInfo, so
// agent-task egress behavior is unchanged. Private/metadata/IPv6 ranges remain
// default-denied by the egress policy (no SSRF to the VPS's own network).
func (s *Server) warmCaptureProxy(ctx context.Context, taskID string) error {
	if s.sandboxClient == nil {
		return fmt.Errorf("no sandbox runner configured")
	}
	wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req := sandbox.ExecRequest{
		Argv:         []string{"/bin/true"},
		Workdir:      "/workspace",
		TimeoutMS:    captureProxyWarmTimeoutMS,
		ScopeDomains: capturePermissiveDomains,
		MITMCA:       s.m.ProxyCACertPEM(),
	}
	// A non-zero exit from /bin/true (e.g. image lacking it) is harmless: the
	// egress proxy container is created by ensureTask BEFORE the command runs, so
	// provisioning succeeds regardless of the command's exit code. We only treat a
	// transport/runner error as a real failure.
	if _, err := s.sandboxClient.Exec(wctx, taskID, req); err != nil {
		return err
	}
	return nil
}

// --- Phase 2: the tunnel bridge -------------------------------------------

// captureTunnel is GET /api/capture/tunnel?session=<id>. It upgrades to a
// WebSocket (nginx mTLS + requireAuth OAuth already applied) and bridges raw bytes
// verbatim between the phone and the capture task's egress-proxy container. It is a
// DUMB byte pipe: the egress proxy handles CONNECT + the recording MITM chain. The
// server is the dialer, so it signals readiness to the phone with a single binary
// 0x00 (0x01 = dial failed), matching the relay's connected-signal convention, and
// then reuses the relay's byte-pipe helpers.
func (s *Server) captureTunnel(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.URL.Query().Get("session"))
	if sessionID == "" {
		writeErr(w, http.StatusBadRequest, "missing session")
		return
	}
	taskID, release, ok := s.captures().resolveTask(sessionID)
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown or closed capture session")
		return
	}
	// Defensive: the session->task map is server-side, but never dial an id that
	// isn't a safe container name component.
	if err := sandbox.ValidateTaskID(taskID); err != nil {
		release()
		writeErr(w, http.StatusInternalServerError, "invalid capture task id")
		return
	}

	// Upgrade with the existing relay upgrader (gorilla/websocket).
	ws, err := relayUpgrader.Upgrade(w, r, nil)
	if err != nil {
		release()
		return
	}
	pc := newPhoneConn(ws)
	go pc.readPump()
	go pc.pingLoop()
	defer func() {
		pc.close()
		release()
	}()

	// Dial the capture task's own egress proxy (HTTP/CONNECT port) by container
	// name over the egress network. No new host-exposed port.
	target := fmt.Sprintf("artex-egress-%s:%d", taskID, sandbox.DefaultProxyPort)
	d := net.Dialer{Timeout: 15 * time.Second}
	conn, err := d.DialContext(r.Context(), "tcp", target)
	if err != nil {
		log.Printf("[capture] tunnel: dial %s failed: %v", target, err)
		_ = pc.writeBinary([]byte{0x01}) // dial failed
		return
	}
	defer conn.Close()

	// Server is the dialer: tell the phone the upstream is connected, then pipe.
	if err := pc.writeBinary([]byte{0x00}); err != nil {
		return
	}
	// Reuse the relay's verbatim byte bridge: egress-proxy conn <-> phone WS. The
	// bridge's "client->phone" direction carries egress-proxy bytes to the phone,
	// and "phone->client" carries the phone's CONNECT/TLS bytes to the egress
	// proxy — exactly what we want. bridge does not touch phoneRelay state.
	s.phoneRelay.bridge(conn, bufio.NewReader(conn), pc)
}

// --- helpers ---------------------------------------------------------------

// newCaptureID returns a random, unguessable session id.
func newCaptureID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// rand.Read never fails on supported platforms; fall back to a timestamp.
		return "cap-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b[:])
}

// capturePermissiveDomains is the PERMISSIVE egress allow list handed to a capture
// task's egress proxy (never to agent tasks). The egress policy matches a host by
// longest domain suffix, and has no literal "allow all" token, so permissiveness is
// expressed as a broad set of public TLD suffixes: a suffix like "com" allows any
// *.com host, "uk" allows *.uk and *.co.uk, etc. This covers essentially every
// real-world web login journey while private/metadata/IPv6 ranges stay denied by
// the policy's defaults. Extend this list if an exotic TLD is ever needed; it is
// intentionally kept in server code (no sandbox/policy change) so agent-task egress
// is untouched.
var capturePermissiveDomains = []string{
	// Generic TLDs
	"com", "net", "org", "io", "co", "ai", "app", "dev", "cloud", "tech",
	"info", "biz", "me", "tv", "cc", "online", "site", "store", "shop",
	"xyz", "digital", "group", "world", "life", "live", "media", "news",
	"gov", "edu", "mil", "int", "academy", "agency", "systems", "solutions",
	"services", "network", "software", "finance", "bank", "health", "care",
	"pro", "name", "mobi", "email", "cloudfront", "page", "link", "click",
	// Common country-code TLDs (each also covers its second-level forms,
	// e.g. "uk" matches co.uk / org.uk / gov.uk).
	"uk", "us", "ca", "de", "fr", "es", "it", "nl", "be", "ch", "at", "se",
	"no", "fi", "dk", "ie", "pt", "pl", "cz", "gr", "ro", "hu", "ru", "ua",
	"tr", "il", "ae", "sa", "in", "pk", "bd", "lk", "cn", "hk", "tw", "jp",
	"kr", "sg", "my", "id", "th", "vn", "ph", "au", "nz", "za", "ng", "ke",
	"eg", "ma", "br", "ar", "cl", "co.in", "mx", "pe", "uy", "ec", "ve",
	"eu", "asia", "cat", "scot", "wales",
}
