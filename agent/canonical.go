package agent

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
	"sync"
)

// Canonical-app map: collapses the many domains of one logical application —
// subdomains, country/brand "zones" (voyagesarabais.com <-> cheapervacations.com,
// the nintendo.* / octopusenergy.* country families, …) — onto a single key, so
// a verified auth recipe reused via SeedReusableAuthArtifact crosses the sibling
// zones instead of being re-discovered per domain. The grouping is DATA, not
// inference: it is generated deterministically into canonical_apps.json and read
// here once at startup. An absent map leaves authHostKey a plain host normalizer.
var (
	canonicalMu      sync.RWMutex
	canonicalDomains map[string]string // registrable domain -> canonical key
)

// LoadCanonicalApps installs the canonical-app map from path. The file's
// "domains" object maps each registrable domain to the canonical key its zone
// family collapses to. A missing file is not an error (canonicalization stays
// off); a present-but-unparseable file is, so a bad deploy is noticed. Returns
// the number of domains loaded. Safe to call once at startup.
func LoadCanonicalApps(path string) (int, error) {
	if strings.TrimSpace(path) == "" {
		return 0, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var doc struct {
		Domains map[string]string `json:"domains"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return 0, err
	}
	m := make(map[string]string, len(doc.Domains))
	for d, canon := range doc.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		canon = strings.ToLower(strings.TrimSpace(canon))
		if d != "" && canon != "" {
			m[d] = canon
		}
	}
	canonicalMu.Lock()
	canonicalDomains = m
	canonicalMu.Unlock()
	return len(m), nil
}

// canonicalHost maps a bare, normalized host to its canonical app key by walking
// suffixes: the full host, then with each leftmost label dropped (down to the
// last two labels), is looked up in the loaded map; the first hit's canonical
// wins. So app.ft.com and globalboardroom.ft.com both reduce to ft.com's key,
// and voyagesarabais.com resolves to its sibling cheapervacations.com. With no
// map loaded or no match, host is returned unchanged (prior behavior).
func canonicalHost(host string) string {
	canonicalMu.RLock()
	m := canonicalDomains
	canonicalMu.RUnlock()
	if len(m) == 0 || host == "" {
		return host
	}
	labels := strings.Split(host, ".")
	for i := 0; i+1 < len(labels); i++ {
		if canon, ok := m[strings.Join(labels[i:], ".")]; ok {
			return canon
		}
	}
	return host
}
