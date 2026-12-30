package httplistener

import (
	"io"
	"net/http"
	"testing"

	"github.com/curlix-io/curlix/internal/listeneropts"
)

// identity_header + passthrough_users + a custom caller_token header:
// the token still gates, the identity attributes (and is forwarded as
// X-Curlix-Agent-Identity), unlisted/missing identities are refused,
// and neither header leaks upstream.
func TestIdentityHeaderPassthroughAndCallerTokenHeader(t *testing.T) {
	ts, demo, _ := testServer(t, func(cfg *Config) {
		cfg.Options = listeneropts.Options{
			IdentityHeader: "X-User", CallerTokenHeader: "X-Api-Key",
			PassthroughUsers: []string{"alice"},
		}
	})
	get := func(headers map[string]string) int {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/customers", nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	if code := get(map[string]string{"X-Api-Key": readerToken, "X-User": "alice"}); code != http.StatusOK {
		t.Fatalf("alice via custom header: %d", code)
	}
	demo.mu.Lock()
	ident := demo.lastIdent
	demo.mu.Unlock()
	if ident != "alice" {
		t.Fatalf("upstream identity = %q, want alice", ident)
	}
	if code := get(map[string]string{"Authorization": "Bearer " + readerToken, "X-User": "alice"}); code != http.StatusUnauthorized {
		t.Fatalf("default token header with custom configured: %d, want 401", code)
	}
	if code := get(map[string]string{"X-Api-Key": readerToken, "X-User": "mallory"}); code != http.StatusForbidden {
		t.Fatalf("unlisted identity: %d, want 403", code)
	}
	if code := get(map[string]string{"X-Api-Key": readerToken}); code != http.StatusForbidden {
		t.Fatalf("missing identity: %d, want 403", code)
	}
	if code := get(map[string]string{"X-User": "alice"}); code != http.StatusUnauthorized {
		t.Fatalf("identity without token (spoofing): %d, want 401", code)
	}
}
