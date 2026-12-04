package server

import (
	"testing"
	"time"
)

func TestParseSetCookies(t *testing.T) {
	now := time.Date(2026, 12, 4, 18, 0, 0, 0, time.UTC)
	set, cleared := parseSetCookies([]string{
		"AWSALB=abc; Expires=Fri, 11 Dec 2026 17:05:41 GMT; Path=/",
		".AspNetCore.revauth-rev=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/; secure; samesite=lax; httponly",
		"sid=new; Max-Age=3600; HttpOnly",
		"gone=x; Max-Age=-1",
	}, now)
	if set["AWSALB"] != "abc" || set["sid"] != "new" || len(set) != 2 {
		t.Errorf("set = %v", set)
	}
	if !cleared[".AspNetCore.revauth-rev"] || !cleared["gone"] || len(cleared) != 2 {
		t.Errorf("cleared = %v", cleared)
	}
}

func TestSessionRefresherQueuesAndExpires(t *testing.T) {
	r := newSessionRefresher()
	r.note("4", "victim", "www.rev.com", []string{"a=1"}, 200)
	r.note("4", "victim", "www.rev.com", []string{"a=2", "b=; Max-Age=0"}, 200)
	u := r.pending[sessionKey{"4", "victim"}]
	// Max-Age=0 deletes the cookie (net/http reports it as MaxAge<0).
	if u == nil || u.set["a"] != "2" || !u.cleared["b"] {
		t.Fatalf("pending = %+v", u)
	}
	at := time.Now()
	r.expired[sessionKey{"4", "victim"}] = at
	if _, ended := r.expiredAt("4", "victim", at.Add(-time.Minute)); !ended {
		t.Fatal("an identity saved before the session ended still reads as live")
	}
	if _, ended := r.expiredAt("4", "victim", at.Add(time.Minute)); ended {
		t.Fatal("a new recording after the end did not clear the mark")
	}
}

func TestCookieStringAndNames(t *testing.T) {
	if got := cookieString(map[string]string{"b": "2", "a": "1"}); got != "a=1; b=2" {
		t.Errorf("cookieString = %q", got)
	}
	n := cookieNames("a=1; .AspNetCore.x=y;bad; c=")
	if !n["a"] || !n[".AspNetCore.x"] || !n["c"] || n["bad"] {
		t.Errorf("cookieNames = %v", n)
	}
}

func TestTransientCookieDoesNotEndSession(t *testing.T) {
	for _, n := range []string{"TempData", ".AspNetCore.Antiforgery.3Tm", "idsrv.probe.s", "XSRF-TOKEN", "AWSALBCORS", "__cf_bm"} {
		if !transientCookie(n) {
			t.Errorf("%s should be transient", n)
		}
	}
	for _, n := range []string{".AspNetCore.Cookies", "ASP.NET_SessionId", "idsrv.session", "rev_session", "auth"} {
		if transientCookie(n) {
			t.Errorf("%s is a session cookie", n)
		}
	}
}
