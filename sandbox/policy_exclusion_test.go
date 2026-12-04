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
