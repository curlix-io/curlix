package identity

import "testing"

// A verifier that cannot be constructed (bad issuer through the
// test seam) is a startup error, never a fallback identity.
func TestGoogleVerifierConstructionError(t *testing.T) {
	cfg := GoogleConfig{Audience: "client-123", AllowedDomains: []string{"example.com"}}
	if _, err := newGoogleVerifier(cfg, nil, nil, "not a url", "", false); err == nil {
		t.Fatal("bad issuer accepted")
	}
}
