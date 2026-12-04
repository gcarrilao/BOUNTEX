package traffic

import (
	"net/http"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// HeaderInjector returns the headers a task's program requires on a request
// to host (nil when none apply). Bug bounty programs ask for a research
// header (X-HackerOne-Research: <user>, X-Bug-Bounty...) on every request;
// adding it here means the agents cannot forget it.
type HeaderInjector func(task, host string) map[string]string

// SetHeaderInjector installs (or clears, with nil) the program header hook.
func (t *Traffic) SetHeaderInjector(fn HeaderInjector) {
	if fn == nil {
		t.headerInject.Store(nil)
		return
	}
	t.headerInject.Store(&fn)
}

// injectProgramHeaders adds the required headers to a task's request. A
// header the request already carries is replaced: the program's value is the
// one that identifies the researcher.
func (s *sink) injectProgramHeaders(f *mproxy.Flow) {
	if s.t == nil || f.Request == nil || f.Request.URL == nil || f.Request.Method == http.MethodConnect {
		return
	}
	fn := s.t.headerInject.Load()
	if fn == nil {
		return
	}
	task := s.t.flowTask(f)
	if task == "" {
		return
	}
	for k, v := range (*fn)(task, f.Request.URL.Hostname()) {
		f.Request.Header.Set(k, v)
	}
}
