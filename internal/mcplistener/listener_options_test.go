package mcplistener

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/listeneropts"
)

// identity_header + passthrough_users + a custom caller_token header:
// the token still gates, the identity attributes upstream, and
// unlisted/missing identities are refused.
func TestIdentityHeaderPassthroughAndCallerTokenHeader(t *testing.T) {
	ts := newTestServer(t, func(cfg *Config) {
		cfg.Options = listeneropts.Options{
			IdentityHeader: "X-User", CallerTokenHeader: "X-Api-Key",
			PassthroughUsers: []string{"alice"},
		}
	})
	do := func(headers map[string]string) int {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(rpc("tools/list", "")))
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		ts.srv.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	if code := do(map[string]string{"X-Api-Key": callerToken, "X-User": "alice"}); code != http.StatusOK {
		t.Fatalf("alice via custom header: %d", code)
	}
	ts.upstream.mu.Lock()
	ident := ts.upstream.identity
	ts.upstream.mu.Unlock()
	if ident != "alice" {
		t.Fatalf("upstream identity = %q, want alice", ident)
	}
	if code := do(map[string]string{"Authorization": "Bearer " + callerToken, "X-User": "alice"}); code != http.StatusUnauthorized {
		t.Fatalf("default token header with custom configured: %d, want 401", code)
	}
	if code := do(map[string]string{"X-Api-Key": callerToken, "X-User": "mallory"}); code != http.StatusForbidden {
		t.Fatalf("unlisted identity: %d, want 403", code)
	}
	if code := do(map[string]string{"X-Api-Key": callerToken}); code != http.StatusForbidden {
		t.Fatalf("missing identity: %d, want 403", code)
	}
	if code := do(map[string]string{"X-User": "alice"}); code != http.StatusUnauthorized {
		t.Fatalf("identity without token (spoofing): %d, want 401", code)
	}
}
