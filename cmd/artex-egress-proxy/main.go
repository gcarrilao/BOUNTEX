package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/sandbox"
)

func envInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func main() {
	taskID := strings.TrimSpace(os.Getenv("ARTEX_TASK_ID"))
	domains := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_DOMAINS"))
	cidrs := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_CIDRS"))
	httpPort := envInt("ARTEX_PROXY_PORT", sandbox.DefaultProxyPort)
	socksPort := envInt("ARTEX_SOCKS_PORT", sandbox.DefaultSocksPort)
	logPath := strings.TrimSpace(os.Getenv("ARTEX_EGRESS_LOG_PATH"))
	if logPath == "" && taskID != "" {
		logPath = fmt.Sprintf("/app/data/tasks/%s/egress.jsonl", taskID)
	}

	logger := sandbox.NewEgressLogger(taskID, logPath, os.Stdout)
	defer logger.Close()

	policy, err := sandbox.NewEgressPolicy(taskID, domains, cidrs, logger)
	if err != nil {
		log.Fatalf("[egress-proxy] invalid scope policy: %v", err)
	}
	// Cloudflare-gated hosts hop through an upstream SOCKS5 (e.g. a phone relay on
	// a residential IP that holds a valid cf_clearance) with remote DNS.
	if us := strings.TrimSpace(os.Getenv("ARTEX_UPSTREAM_SOCKS")); us != "" {
		hosts := sandbox.ParseCSV(os.Getenv("ARTEX_UPSTREAM_SOCKS_HOSTS"))
		policy.SetUpstreamSOCKS(us, hosts)
		log.Printf("[egress-proxy] task=%s upstream socks=%s hosts=%d", taskID, us, len(hosts))
	}
	proxy := sandbox.NewEgressProxy(policy)
	if mitm := strings.TrimSpace(os.Getenv("ARTEX_MITM_ADDR")); mitm != "" {
		proxy.Chain = &sandbox.ChainConfig{
			MITMAddr:    mitm,
			TaskID:      taskID,
			TaskToken:   strings.TrimSpace(os.Getenv("ARTEX_MITM_TOKEN")),
			ReturnToken: strings.TrimSpace(os.Getenv("ARTEX_MITM_RETURN_TOKEN")),
		}
		log.Printf("[egress-proxy] task=%s recording chain via %s", taskID, mitm)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	httpAddr := fmt.Sprintf(":%d", httpPort)
	socksAddr := fmt.Sprintf(":%d", socksPort)
	log.Printf("[egress-proxy] task=%s http=%s socks5=%s domains=%d cidrs=%d", taskID, httpAddr, socksAddr, len(domains), len(cidrs))
	if err := proxy.ListenAndServe(ctx, httpAddr, socksAddr); err != nil {
		log.Fatalf("[egress-proxy] failed: %v", err)
	}
}
