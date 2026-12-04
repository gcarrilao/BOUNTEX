package traffic

import (
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/chain"
)

// A task's request through the chain gets its program's headers; the
// operator's own (unattributed) traffic is left alone.
func TestProgramHeaderInjection(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	const secret = "runner-secret"
	tr.SetSandboxChain(secret, "", func(task string) string { return "artex-egress-" + task + ":3128" })
	tr.SetHeaderInjector(func(task, host string) map[string]string {
		if task == "7" && host == "crapi.lab" {
			return map[string]string{"X-HackerOne-Research": "me"}
		}
		return nil
	})
	s := &sink{t: tr}
	conn := &addrConn{local: tcpAddr("127.0.0.1:8788"), remote: tcpAddr("172.30.0.5:40000")}
	s.Requestheaders(chainFlow(conn, http.MethodConnect, chain.BasicAuth("task-7", chain.TaskToken(secret, "7"))))
	f := chainFlow(conn, http.MethodGet, "")
	f.Request.Header.Set("X-HackerOne-Research", "spoofed")
	s.Requestheaders(f)
	if got := f.Request.Header.Get("X-HackerOne-Research"); got != "me" {
		t.Fatalf("task request header = %q", got)
	}
	local := &addrConn{local: tcpAddr("10.9.9.9:8788"), remote: tcpAddr("10.9.9.9:50000")}
	g := chainFlow(local, http.MethodGet, "")
	s.Requestheaders(g)
	if g.Request.Header.Get("X-HackerOne-Research") != "" {
		t.Fatal("header added to unattributed traffic")
	}
}
