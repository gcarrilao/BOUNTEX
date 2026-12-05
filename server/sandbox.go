package server

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// SandboxClient is the subset of *sandbox.Client used by the panel server & engine.
type SandboxClient interface {
	Health(ctx context.Context) (sandbox.HealthResponse, error)
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
	Kill(ctx context.Context, taskID string) (sandbox.KillResponse, error)
	Delete(ctx context.Context, taskID string) (sandbox.DeleteResponse, error)
}

// WithSandbox configures the panel's sandbox execution mode ("required" or "off")
// and its artex-runner client (CONTRACT.md §6).
func WithSandbox(client SandboxClient, mode string) Option {
	return func(s *Server) {
		s.sandboxClient = client
		s.sandboxMode = mode
	}
}

// LogSandboxOffBanner logs one prominent startup warning when ARTEX_SANDBOX=off
// is explicitly selected (CONTRACT.md §6).
func LogSandboxOffBanner() {
	bar := strings.Repeat("!", 78)
	log.Print("[sandbox] " + bar)
	log.Print("[sandbox] !! WARNING: SANDBOX IS OFF (ARTEX_SANDBOX=off) — EXPLICIT DEGRADED MODE.")
	log.Print("[sandbox] !! Agent commands will execute locally on the panel container instead of")
	log.Print("[sandbox] !! isolated per-task artex-worker containers. Do not use with untrusted targets.")
	log.Print("[sandbox] " + bar)
}

// checkSandboxReady verifies artex-runner is reachable and connected to Docker
// before starting a task in ARTEX_SANDBOX=required mode.
func (s *Server) checkSandboxReady(ctx context.Context) error {
	if s.sandboxMode != sandbox.ModeRequired {
		return nil
	}
	if s.sandboxClient == nil {
		return fmt.Errorf("%w: ARTEX_SANDBOX=required but no runner client is configured (set ARTEX_RUNNER_URL and ARTEX_RUNNER_TOKEN)", sandbox.ErrRunnerUnavailable)
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := s.sandboxClient.Health(hctx)
	if err != nil {
		return fmt.Errorf("cannot start task: sandbox runner unavailable (%w)", err)
	}
	if !h.OK || !h.Docker {
		return fmt.Errorf("cannot start task: %w (health ok=%v docker=%v)", sandbox.ErrDockerUnavailable, h.OK, h.Docker)
	}
	return nil
}

// taskSandboxRunInfo builds the per-task sandbox metadata (including scope
// domains and CIDRs for the per-task egress proxy) from PostgreSQL.
func taskSandboxRunInfo(pg *db.DB, dataDir, taskID string) agent.SandboxRunInfo {
	info := agent.SandboxRunInfo{
		TaskID:  taskID,
		TaskDir: filepath.Join(dataDir, "tasks", taskID),
	}
	if pg == nil {
		return info
	}
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || tid <= 0 {
		return info
	}
	seenDom := map[string]bool{}
	seenCIDR := map[string]bool{}
	addDom := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		if d != "" && !seenDom[d] {
			seenDom[d] = true
			info.ScopeDomains = append(info.ScopeDomains, d)
		}
	}
	addCIDR := func(c string) {
		c = strings.TrimSpace(c)
		if c != "" && !seenCIDR[c] {
			seenCIDR[c] = true
			info.ScopeCIDRs = append(info.ScopeCIDRs, c)
		}
	}
	var companyIDs []int64
	seenComp := map[int64]bool{}
	if rows, err := pg.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), COALESCE(company_id,0) FROM task_scope WHERE task_id=$1 AND approved_by_operator=true AND COALESCE(expanded,false)=false`, tid); err == nil {
		defer rows.Close()
		for rows.Next() {
			var kind, dom, netStr, val string
			var compID int64
			if rows.Scan(&kind, &dom, &netStr, &val, &compID) == nil {
				switch kind {
				case "company":
					if compID > 0 && !seenComp[compID] {
						seenComp[compID] = true
						companyIDs = append(companyIDs, compID)
					}
				case "domain", "root_domain", "subdomain":
					if dom != "" {
						addDom(dom)
					} else {
						addDom(val)
					}
				case "cidr", "ip", "ip_range":
					if netStr != "" {
						addCIDR(netStr)
					} else {
						addCIDR(val)
					}
				}
			}
		}
	}
	// Expand company-scoped tasks (task_scope.kind='company') from company_scope
	// and attributed company assets so company-scoped tasks reach their targets.
	for _, cid := range companyIDs {
		exact := companyScopeExact(pg, cid)
		if rows, err := pg.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), raw FROM company_scope WHERE company_id=$1`, cid); err == nil {
			for rows.Next() {
				var kind, dom, netStr, raw string
				if rows.Scan(&kind, &dom, &netStr, &raw) == nil {
					switch kind {
					case "domain":
						if d := scopeDomainEntry(dom, raw, exact); strings.HasPrefix(d, "=") {
							if !seenDom[d] {
								seenDom[d] = true
								info.ScopeDomains = append(info.ScopeDomains, d)
							}
						} else {
							addDom(d)
						}
					case "ip", "cidr":
						addCIDR(netStr)
					}
				}
			}
			rows.Close()
		}
		if exact {
			// The platform's scope is the whole scope: discovered assets do not widen it.
		} else if rows, err := pg.Query(`SELECT COALESCE(root_domain,''), COALESCE(domain,''), COALESCE(ip,'') FROM assets WHERE company_id=$1`, cid); err == nil {
			for rows.Next() {
				var rdom, dom, ip string
				if rows.Scan(&rdom, &dom, &ip) == nil {
					if rdom != "" {
						addDom(rdom)
					}
					if dom != "" {
						addDom(dom)
					}
					if ip != "" {
						addCIDR(ip)
					}
				}
			}
			rows.Close()
		}
		// The program's out-of-scope assets travel in the same list with a "!"
		// prefix; the egress policy lets the most specific entry win.
		if rows, err := pg.Query(`SELECT domain FROM company_scope_exclusions WHERE company_id=$1`, cid); err == nil {
			for rows.Next() {
				var dom string
				if rows.Scan(&dom) == nil && dom != "" && !seenDom["!"+dom] {
					seenDom["!"+dom] = true
					info.ScopeDomains = append(info.ScopeDomains, "!"+strings.ToLower(dom))
				}
			}
			rows.Close()
		}
	}
	if rows, err := pg.Query(`SELECT kind, pattern FROM task_intercept_rules WHERE task_id=$1 AND enabled=true AND action='allow'`, tid); err == nil {
		defer rows.Close()
		for rows.Next() {
			var kind, pat string
			if rows.Scan(&kind, &pat) == nil {
				switch kind {
				case "exact_domain", "domain_suffix":
					addDom(pat)
				case "cidr", "ip":
					addCIDR(pat)
				}
			}
		}
	}
	return info
}

// companyScopeExact reports whether the program's scope came from a platform
// (companies.scope_exact): its host rules are exact and assets do not widen it.
func companyScopeExact(pg *db.DB, cid int64) bool {
	var exact bool
	_ = pg.QueryRow(`SELECT scope_exact FROM companies WHERE id=$1`, cid).Scan(&exact)
	return exact
}

// scopeDomainEntry is the egress-policy entry of one domain rule: "=host" when
// the program is exact and the rule names a host rather than "*.domain".
func scopeDomainEntry(domain, raw string, exact bool) string {
	if exact && !strings.HasPrefix(strings.TrimSpace(raw), "*.") {
		return "=" + strings.ToLower(strings.TrimSpace(domain))
	}
	return domain
}
