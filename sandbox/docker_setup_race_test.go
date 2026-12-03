package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Several workers of one task exec at once right after a scope change: every
// call sees a stale scope and recreates the egress proxy. Without per-task
// serialization two calls delete and re-create the same container name and
// the second create fails with 409 "name already in use" (seen live).
func TestEnsureTaskConcurrentScopeChangeNoNameConflict(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	exists := map[string]bool{"artex-egress-trace": true, "artex-worker-trace": true}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/artex-task-"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Internal": true,
				"Labels":   map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "trace"},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": false, "Labels": map[string]string{}})
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
			mu.Lock()
			delete(exists, strings.TrimPrefix(p, "/containers/"))
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && p == "/containers/create":
			name := r.URL.Query().Get("name")
			time.Sleep(20 * time.Millisecond) // widen the window a racing caller needs
			mu.Lock()
			taken := exists[name]
			exists[name] = true
			mu.Unlock()
			if taken {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"message":"Conflict. The container name is already in use"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": name})
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })

	ws, au := t.TempDir(), t.TempDir()
	b := NewDockerBackend(DockerConfig{SocketPath: sock, WorkspaceRoot: ws, HostWorkspaceRoot: ws, AuditRoot: au, HostAuditRoot: au})
	b.tasks["trace"] = &taskContainers{
		taskID: "trace", workerID: "artex-worker-trace", proxyID: "artex-egress-trace",
		netName: "artex-task-trace", scopeHash: scopeFingerprint(nil, nil), // old (empty) scope
	}

	const n = 3
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = b.ensureTask(context.Background(), "trace", []string{"crapi.lab"}, nil, "")
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent ensureTask %d failed: %v", i, err)
		}
	}
	if got := b.tasks["trace"].scopeHash; got != scopeFingerprint([]string{"crapi.lab"}, nil) {
		t.Fatalf("scope not applied: %q", got)
	}
}
