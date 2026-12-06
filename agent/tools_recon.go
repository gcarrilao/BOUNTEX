package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// reconConfig points at bountyhound's f/system/recon_context Windmill script
// (run_wait_result URL) and a Windmill token whose only scope is running that
// script. Set by server.New from ARTEX_RECON_URL / ARTEX_RECON_TOKEN, before the
// secret scrub. Zero value = the tool says it is not configured.
var reconConfig struct{ URL, Token string }

// SetReconConfig replaces the recon-context endpoint (startup / tests).
func SetReconConfig(url, token string) {
	reconConfig.URL, reconConfig.Token = strings.TrimSpace(url), strings.TrimSpace(token)
}

// reconMaxBytes caps what one call returns to the model.
const reconMaxBytes = 60000

// reconClient goes straight to Windmill on the internal network: never through
// a proxy (HTTP(S)_PROXY in the environment is for the agents' traffic).
var reconClient = &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{Proxy: nil}}

// reconFetch runs the script for one host; tests replace it.
var reconFetch = func(ctx context.Context, url, token, host string) ([]byte, error) {
	body, _ := json.Marshal(map[string]string{"host": host})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := reconClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 4*reconMaxBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("recon pipeline answered %d: %.300s", resp.StatusCode, out)
	}
	return out, nil
}

func (t *ToolSet) reconContext() actool.CoreTool {
	return readTool("recon_context",
		"What the bountyhound recon pipeline already found on a host, without sending it a single request: its HTTP services, the triage review (score, reasons, suggested focus), app-probe results (access, WAF/CDN tier, confirmed exposures such as API specs, GraphQL, .git, actuator, Host header and internal vhost checks, CORS, takeover, quote breaks), nuclei hits, crawled URLs with their parameters, JS files, secrets by rule (never the value; public-by-design keys are marked), redirect parameters, verified reflections, login pages, and other hosts of the program that look like the same app. Call it at the start of work on a host, and whenever you need a URL list or the recon leads again. The leads are unconfirmed: verify before relying on one.",
		obj(map[string]any{"host": str("host name, e.g. api.example.com (a URL works too)")}, "host"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if reconConfig.URL == "" || reconConfig.Token == "" {
				return actool.Errorf("the recon pipeline is not connected (ARTEX_RECON_URL/ARTEX_RECON_TOKEN unset)"), nil
			}
			var in struct {
				Host string `json:"host"`
			}
			if err := json.Unmarshal(raw, &in); err != nil || strings.TrimSpace(in.Host) == "" {
				return actool.Errorf("host is required"), nil
			}
			out, err := reconFetch(ctx, reconConfig.URL, reconConfig.Token, strings.TrimSpace(in.Host))
			if err != nil {
				return actool.Errorf("recon_context: " + err.Error()), nil
			}
			if len(out) > reconMaxBytes {
				out = append(out[:reconMaxBytes], []byte("\n…[truncated]")...)
			}
			return actool.Text(string(out)), nil
		})
}
