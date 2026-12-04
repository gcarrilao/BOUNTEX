package sandbox

import "testing"

func TestFilterPanelEnvKeepsWorkerProxyAndCA(t *testing.T) {
	got := FilterPanelEnv([]string{
		"HTTPS_PROXY=http://pace@bountex-mitm:8080", "https_proxy=http://x",
		"CURL_CA_BUNDLE=/app/data/traffic/_ca/mitmproxy-ca-cert.pem",
		"SSL_CERT_FILE=/app/data/traffic/_ca/mitmproxy-ca-cert.pem",
		"REQUESTS_CA_BUNDLE=/a", "GIT_SSL_CAINFO=/a", "NODE_EXTRA_CA_CERTS=/a",
		"NODE_USE_ENV_PROXY=1",
	})
	for k := range got {
		if k != "NODE_USE_ENV_PROXY" {
			t.Errorf("panel %s crossed into the worker", k)
		}
	}
	if got["NODE_USE_ENV_PROXY"] != "1" {
		t.Errorf("NODE_USE_ENV_PROXY dropped: %v", got)
	}
}
