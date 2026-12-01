package identity

import "testing"

func TestPartsFromHeads(t *testing.T) {
	req := "GET /me HTTP/1.1\nHost: api.example.com\nCookie: a=1; sid=old\nAuthorization: Bearer jwt.tok\n"
	resp := "HTTP/1.1 200 OK\nSet-Cookie: sid=new; Path=/; HttpOnly\nSet-Cookie: csrf=xyz; Secure\nContent-Type: application/json\n"

	p := PartsFromHeads(req, resp)
	if p.Bearer != "jwt.tok" {
		t.Errorf("Bearer = %q, want jwt.tok", p.Bearer)
	}
	// request sid=old overridden by Set-Cookie sid=new; csrf added; a=1 kept; sorted.
	if p.Cookie != "a=1; csrf=xyz; sid=new" {
		t.Errorf("Cookie = %q", p.Cookie)
	}
}

func TestPartsFromHeadsBasicAuthKept(t *testing.T) {
	p := PartsFromHeads("Authorization: Basic dXNlcjpwYXNz\n", "")
	if p.Bearer != "" {
		t.Errorf("Basic should not become Bearer, got %q", p.Bearer)
	}
	if p.Headers["Authorization"] != "Basic dXNlcjpwYXNz" {
		t.Errorf("Basic header = %q", p.Headers["Authorization"])
	}
}

func TestMergeCookies(t *testing.T) {
	if got, want := MergeCookies("a=1; sid=old", "sid=new; csrf=x"), "a=1; csrf=x; sid=new"; got != want {
		t.Errorf("MergeCookies = %q, want %q", got, want)
	}
	if got := MergeCookies("", "s=1"); got != "s=1" {
		t.Errorf("empty old: %q", got)
	}
	if got := MergeCookies("s=1", ""); got != "s=1" {
		t.Errorf("empty new: %q", got)
	}
	if got := MergeCookies("", ""); got != "" {
		t.Errorf("both empty: %q", got)
	}
}

func TestPartsFromHeadsEmpty(t *testing.T) {
	p := PartsFromHeads("", "")
	if p.Cookie != "" || p.Bearer != "" || len(p.Headers) != 0 {
		t.Errorf("empty heads should yield empty parts, got %+v", p)
	}
}
