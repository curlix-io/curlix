package httplistener

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/identity"
)

// TestCoverageRestoreOIDCValidationAndVerifierErrors: an invalid
// caller or approver OIDC trust is a startup error naming the
// offending entry, and New's defensive verifier-construction
// branches propagate failures with the same context (cfg.Validate
// makes them unreachable without the seam today).
func TestCoverageRestoreOIDCValidationAndVerifierErrors(t *testing.T) {
	badIssuer := &identity.Config{Issuer: "http://idp.example.com"} // http without allowInsecureHttp

	cfg := covConfig()
	cfg.Callers = []Caller{{Name: "agents", OIDC: badIssuer}}
	if err := cfg.Validate(); err == nil ||
		!strings.Contains(err.Error(), `callers[0] "agents"`) ||
		!strings.Contains(err.Error(), "oidc issuer") {
		t.Fatalf("invalid caller oidc must fail validation: %v", err)
	}

	cfg = covConfig()
	cfg.ApproverOIDC = badIssuer
	if err := cfg.Validate(); err == nil ||
		!strings.Contains(err.Error(), "approverOidc") ||
		!strings.Contains(err.Error(), "oidc issuer") {
		t.Fatalf("invalid approver oidc must fail validation: %v", err)
	}

	orig := newIdentityVerifier
	t.Cleanup(func() { newIdentityVerifier = orig })
	newIdentityVerifier = func(identity.Config, *http.Client, func() time.Time) (*identity.Verifier, error) {
		return nil, errors.New("verifier boom")
	}
	goodIssuer := &identity.Config{Issuer: "https://idp.example.com", Groups: []string{"platform"}}

	cfg = covConfig()
	cfg.Callers = []Caller{{Name: "agents", OIDC: goodIssuer}}
	if srv, err := New(cfg, Options{}); err == nil || srv != nil ||
		!strings.Contains(err.Error(), `caller "agents": verifier boom`) {
		t.Fatalf("caller verifier error must propagate: srv=%v err=%v", srv, err)
	}

	cfg = covConfig()
	cfg.ApproverOIDC = goodIssuer
	if srv, err := New(cfg, Options{}); err == nil || srv != nil ||
		!strings.Contains(err.Error(), "approverOidc: verifier boom") {
		t.Fatalf("approver verifier error must propagate: srv=%v err=%v", srv, err)
	}
}
