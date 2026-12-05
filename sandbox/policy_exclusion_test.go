package sandbox

import "testing"

// Out-of-scope entries ("!x") block their hosts, and the most specific entry
// wins: an exclusion of a whole domain does not block a host the program lists
// explicitly as in scope.
func TestEgressPolicyExclusions(t *testing.T) {
	p, err := NewEgressPolicy("1", []string{"cdd.io", "metronet.com", "www.metronet.com", "!info.cdd.io", "!metronet.com", "!*.legacy.cdd.io"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"pentest.cdd.io":       true,
		"cdd.io":               true,
		"info.cdd.io":          false,
		"a.info.cdd.io":        false,
		"x.legacy.cdd.io":      false,
		"www.metronet.com":     true,
		"api.www.metronet.com": true,
		"metronet.com":         false,
		"shop.metronet.com":    false,
		"evil.com":             false,
	} {
		if got := p.HostInScope(host); got != want {
			t.Errorf("HostInScope(%s) = %v, want %v", host, got, want)
		}
	}
	if len(p.Domains) != 3 || len(p.Excluded) != 3 {
		t.Fatalf("domains %v excluded %v", p.Domains, p.Excluded)
	}
}

func TestEgressPolicyExactHosts(t *testing.T) {
	p, err := NewEgressPolicy("t", []string{"=cursor.com", "*.x.com", "=chat.x.com", "!money.x.com", "=gone.x.com", "!gone.x.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"cursor.com":      true,  // the exact host
		"api.cursor.com":  false, // not its subdomains
		"chat.x.com":      true,
		"a.chat.x.com":    true, // *.x.com covers it anyway
		"money.x.com":     false,
		"gone.x.com":      false, // an exclusion of the same host wins
		"notcursor.com":   false,
		"cursor.com.evil": false,
	} {
		if got := p.HostInScope(host); got != want {
			t.Errorf("HostInScope(%q) = %v, want %v", host, got, want)
		}
	}
}
