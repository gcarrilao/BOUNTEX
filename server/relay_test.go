package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	xproxy "golang.org/x/net/proxy"
)

// TestPhoneRelayEndToEnd drives the whole server-side path: a fake phone parks an
// idle WS, a SOCKS5 CONNECT pops it, the phone receives OPEN + replies ready, and
// bytes echo back through the bridge.
func TestPhoneRelayEndToEnd(t *testing.T) {
	pr := newPhoneRelay()

	// WS front door (stands in for the mTLS :8444 /api/relay/phone route).
	ts := httptest.NewServer(http.HandlerFunc(pr.handlePhoneWS))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	// SOCKS listener the egress proxy would dial.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go pr.serveSOCKS(ctx, ln)

	// Fake phone: connect, then on OPEN reply ready (0x00) and echo binary frames.
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	gotOpen := make(chan string, 1)
	go func() {
		for {
			mt, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if mt == websocket.TextMessage && strings.HasPrefix(string(data), "OPEN\n") {
				gotOpen <- string(data)
				_ = ws.WriteMessage(websocket.BinaryMessage, []byte{0x00}) // ready
				continue
			}
			if mt == websocket.BinaryMessage {
				_ = ws.WriteMessage(websocket.BinaryMessage, data) // echo
			}
		}
	}()

	// Wait until the phone is parked idle.
	deadline := time.Now().Add(2 * time.Second)
	for len(pr.idle) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(pr.idle) == 0 {
		t.Fatal("phone did not park in idle pool")
	}

	// SOCKS5 client through the relay.
	d, err := xproxy.SOCKS5("tcp", ln.Addr().String(), nil, &net.Dialer{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	cd := d.(xproxy.ContextDialer)
	dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dcancel()
	conn, err := cd.DialContext(dctx, "tcp", "cheapervacations.com:443")
	if err != nil {
		t.Fatalf("socks dial: %v", err)
	}
	defer conn.Close()

	select {
	case op := <-gotOpen:
		if !strings.Contains(op, "cheapervacations.com") || !strings.Contains(op, "443") {
			t.Fatalf("OPEN wrong target: %q", op)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("phone never got OPEN")
	}

	// Round-trip bytes through the bridge.
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	want := []byte("hello-cloudflare")
	if _, err := conn.Write(want); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(want))
	n := 0
	for n < len(want) {
		m, err := conn.Read(got[n:])
		if err != nil {
			t.Fatalf("read: %v (got %q)", err, got[:n])
		}
		n += m
	}
	if string(got) != string(want) {
		t.Fatalf("echo mismatch: got %q want %q", got, want)
	}
}
