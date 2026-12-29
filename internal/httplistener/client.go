package httplistener

import (
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// defaultClient builds the upstream client: no redirect following (a 3xx is
// returned to the caller as-is, so the upstream cannot bounce the agent to
// an unconfigured host), bounded dial/TLS/header timeouts.
func defaultClient(cfg Config) *http.Client {
	transport := &http.Transport{
		Proxy: nil, // upstream is explicit; never honor ambient proxy env
		DialContext: (&net.Dialer{
			Timeout: 10 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: cfg.upstreamTimeout(),
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
	}
	if cfg.UpstreamInsecureSkipVerify {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true} //nolint:gosec // explicit dev-only opt-in
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
