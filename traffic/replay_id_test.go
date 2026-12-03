package traffic

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestReplayIDHandoff(t *testing.T) {
	ch := watchReplayID("n1")
	publishReplayID("other", "1-0001") // a different nonce is not delivered
	publishReplayID("n1", "1-0002")
	select {
	case id := <-ch:
		if id != "1-0002" {
			t.Fatalf("got %q", id)
		}
	default:
		t.Fatal("id was not published to the waiting replay")
	}
	// Publishing twice, or after unwatch, must not block or panic.
	publishReplayID("n1", "1-0003")
	unwatchReplayID("n1")
	publishReplayID("", "x")
	publishReplayID("n2", "")
}

// Concurrent replays of the same path in the same second each get the capture
// id of exactly their own exchange (the old host+path+second lookup could
// return a sibling's).
func TestReplayReturnsOwnExchangeID(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "who="+r.URL.Query().Get("who"))
	}))
	t.Cleanup(target.Close)
	tr, _, _ := startProxy(t)

	const n = 6
	ids := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res, err := tr.Replay(context.Background(), ReplayRequest{Method: http.MethodGet, URL: target.URL + "/obj/1?who=" + strconv.Itoa(i)})
			if err != nil {
				t.Errorf("replay %d: %v", i, err)
				return
			}
			ids[i] = res.ExchangeID
		}(i)
	}
	wg.Wait()

	seen := map[string]bool{}
	for i, id := range ids {
		if id == "" {
			t.Fatalf("replay %d returned no exchange id", i)
		}
		if seen[id] {
			t.Fatalf("exchange id %s returned to two replays", id)
		}
		seen[id] = true
		var gotURL string
		if err := tr.ReadEvidence(context.Background(), []string{id}, func(e EvidenceExchange) error {
			gotURL = e.URL
			return nil
		}); err != nil {
			t.Fatalf("read %s: %v", id, err)
		}
		if !strings.HasSuffix(gotURL, "who="+strconv.Itoa(i)) {
			t.Fatalf("replay %d got exchange %s for %q", i, id, gotURL)
		}
	}
}
