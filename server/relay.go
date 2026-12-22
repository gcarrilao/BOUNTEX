package server

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// phoneRelay is a reverse-SOCKS relay: Cloudflare-gated egress hops out through
// the operator's phone, whose residential IP holds a valid cf_clearance that the
// runner's datacenter IP cannot reuse. The phone app opens a POOL of idle WSS
// connections to /api/relay/phone (through the mTLS :8444 front door); each
// carries exactly ONE tunneled TCP stream, so there is no multiplexing. A local
// SOCKS5 listener — the one a task's egress proxy dials via ARTEX_UPSTREAM_SOCKS —
// pops an idle phone connection per CONNECT, tells it the target host:port, waits
// for the phone to dial, then pipes raw bytes between the two.
//
// Wire protocol over WS binary messages, once a connection is popped:
//  1. server -> phone : text  "OPEN\n<host>\n<port>"
//  2. phone  -> server: binary 1 byte, 0x00 = connected, else failed
//  3. both   : binary frames carry raw TCP bytes in each direction
type phoneRelay struct {
	idle chan *phoneConn
}

type phoneConn struct {
	ws      *websocket.Conn
	inbound chan []byte
	writeMu sync.Mutex
	done    chan struct{}
	dead    atomic.Bool
}

func newPhoneRelay() *phoneRelay {
	return &phoneRelay{idle: make(chan *phoneConn, 512)}
}

func newPhoneConn(ws *websocket.Conn) *phoneConn {
	return &phoneConn{ws: ws, inbound: make(chan []byte, 64), done: make(chan struct{})}
}

func (pc *phoneConn) close() {
	if pc.dead.Swap(true) {
		return
	}
	close(pc.done)
	_ = pc.ws.Close()
}

// readPump feeds every inbound binary message into pc.inbound until the socket
// errors; it is the single reader of the websocket for the connection's life.
func (pc *phoneConn) readPump() {
	defer pc.close()
	pc.ws.SetReadLimit(4 << 20)
	pc.ws.SetPongHandler(func(string) error {
		_ = pc.ws.SetReadDeadline(time.Now().Add(70 * time.Second))
		return nil
	})
	for {
		_ = pc.ws.SetReadDeadline(time.Now().Add(70 * time.Second))
		mt, data, err := pc.ws.ReadMessage()
		if err != nil {
			return
		}
		if mt != websocket.BinaryMessage || len(data) == 0 {
			continue
		}
		select {
		case pc.inbound <- data:
		case <-pc.done:
			return
		}
	}
}

func (pc *phoneConn) pingLoop() {
	t := time.NewTicker(25 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-pc.done:
			return
		case <-t.C:
			pc.writeMu.Lock()
			_ = pc.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
			err := pc.ws.WriteMessage(websocket.PingMessage, nil)
			pc.writeMu.Unlock()
			if err != nil {
				pc.close()
				return
			}
		}
	}
}

func (pc *phoneConn) writeText(s string) error {
	pc.writeMu.Lock()
	defer pc.writeMu.Unlock()
	_ = pc.ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return pc.ws.WriteMessage(websocket.TextMessage, []byte(s))
}

func (pc *phoneConn) writeBinary(b []byte) error {
	pc.writeMu.Lock()
	defer pc.writeMu.Unlock()
	_ = pc.ws.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return pc.ws.WriteMessage(websocket.BinaryMessage, b)
}

var relayUpgrader = websocket.Upgrader{
	ReadBufferSize:  32 << 10,
	WriteBufferSize: 32 << 10,
	CheckOrigin:     func(*http.Request) bool { return true },
}

// handlePhoneWS upgrades an idle phone connection and parks it in the pool. The
// mTLS :8444 front door has already authenticated the phone's client cert, so no
// extra auth is enforced here. The handler blocks until the connection is used
// and closed (or dies), which keeps the websocket alive in the pool.
func (pr *phoneRelay) handlePhoneWS(w http.ResponseWriter, r *http.Request) {
	ws, err := relayUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	pc := newPhoneConn(ws)
	go pc.readPump()
	go pc.pingLoop()
	select {
	case pr.idle <- pc:
	default:
		pc.close()
		return
	}
	<-pc.done
}

// popIdle returns a live idle phone connection, discarding dead ones, or nil if
// none arrives before ctx is done.
func (pr *phoneRelay) popIdle(ctx context.Context) *phoneConn {
	for {
		select {
		case <-ctx.Done():
			return nil
		case pc := <-pr.idle:
			if !pc.dead.Load() {
				return pc
			}
		}
	}
}

// serveSOCKS runs the SOCKS5 CONNECT listener the egress proxies use. Every
// accepted connection is bridged out through one idle phone connection.
func (pr *phoneRelay) serveSOCKS(ctx context.Context, ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go pr.handleSOCKSConn(ctx, c)
	}
}

func (pr *phoneRelay) handleSOCKSConn(ctx context.Context, c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	host, port, err := socks5ReadConnect(c, br)
	if err != nil {
		return
	}

	popCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	pc := pr.popIdle(popCtx)
	cancel()
	if pc == nil {
		_, _ = c.Write(socksReply(0x05)) // 0x05 connection refused: no phone online
		return
	}
	defer pc.close()

	if err := pc.writeText(fmt.Sprintf("OPEN\n%s\n%d", host, port)); err != nil {
		_, _ = c.Write(socksReply(0x01))
		return
	}
	// Wait for the phone's 1-byte dial status.
	select {
	case <-time.After(25 * time.Second):
		_, _ = c.Write(socksReply(0x04)) // host unreachable
		return
	case <-pc.done:
		_, _ = c.Write(socksReply(0x04))
		return
	case msg := <-pc.inbound:
		if len(msg) == 0 || msg[0] != 0x00 {
			_, _ = c.Write(socksReply(0x05))
			return
		}
	}
	if _, err := c.Write(socksReply(0x00)); err != nil {
		return
	}
	pr.bridge(c, br, pc)
}

// bridge pipes the SOCKS client and the phone connection until either side ends.
func (pr *phoneRelay) bridge(c net.Conn, br *bufio.Reader, pc *phoneConn) {
	var wg sync.WaitGroup
	wg.Add(2)
	// client -> phone
	go func() {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			n, err := br.Read(buf)
			if n > 0 {
				if werr := pc.writeBinary(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		pc.close()
	}()
	// phone -> client
	go func() {
		defer wg.Done()
		for {
			select {
			case <-pc.done:
				return
			case data := <-pc.inbound:
				if _, err := c.Write(data); err != nil {
					pc.close()
					return
				}
			}
		}
	}()
	wg.Wait()
}

// socks5ReadConnect performs the SOCKS5 greeting and reads a CONNECT request,
// returning the requested host and port. Only CONNECT with no auth is supported.
func socks5ReadConnect(c net.Conn, br *bufio.Reader) (string, int, error) {
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	defer c.SetDeadline(time.Time{})

	ver, err := br.ReadByte()
	if err != nil || ver != 0x05 {
		return "", 0, errors.New("socks: bad version")
	}
	n, err := br.ReadByte()
	if err != nil {
		return "", 0, err
	}
	if _, err := io.CopyN(io.Discard, br, int64(n)); err != nil {
		return "", 0, err
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil { // no auth
		return "", 0, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return "", 0, errors.New("socks: bad request")
	}
	if hdr[1] != 0x01 { // CONNECT only
		_, _ = c.Write(socksReply(0x07))
		return "", 0, errors.New("socks: unsupported command")
	}
	var host string
	switch hdr[3] {
	case 0x01:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", 0, err
		}
		ip, _ := netip.AddrFromSlice(buf)
		host = ip.String()
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			return "", 0, err
		}
		buf := make([]byte, int(l))
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", 0, err
		}
		host = string(buf)
	case 0x04:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", 0, err
		}
		ip, _ := netip.AddrFromSlice(buf)
		host = ip.String()
	default:
		_, _ = c.Write(socksReply(0x08))
		return "", 0, errors.New("socks: bad address type")
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return "", 0, err
	}
	return strings.TrimSpace(host), int(binary.BigEndian.Uint16(portBuf)), nil
}

// socksReply builds a minimal SOCKS5 reply with the given status and a zero bind
// address (0x00 = success).
func socksReply(status byte) []byte {
	return []byte{0x05, status, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
}

// startPhoneRelay builds the relay and, when socksAddr is non-empty, starts the
// SOCKS5 listener the egress proxies dial. The websocket route is registered
// separately in Server.Handler. A failure to bind the SOCKS port is logged, not
// fatal: the rest of the server runs. Returns the relay (SOCKS disabled or not).
func startPhoneRelay(ctx context.Context, socksAddr string) *phoneRelay {
	pr := newPhoneRelay()
	socksAddr = strings.TrimSpace(socksAddr)
	if socksAddr == "" {
		return pr
	}
	ln, err := net.Listen("tcp", socksAddr)
	if err != nil {
		slog.Error("[relay] cannot bind phone-relay SOCKS", "addr", socksAddr, "err", err)
		return pr
	}
	slog.Info("[relay] phone-relay SOCKS listening", "addr", socksAddr)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		if err := pr.serveSOCKS(ctx, ln); err != nil {
			slog.Error("[relay] phone-relay SOCKS stopped", "err", err)
		}
	}()
	return pr
}
