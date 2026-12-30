package identity

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Google ID-token caller authentication (google_identity in
// curlix.yaml). The issuer and JWKS endpoint are fixed to Google's
// hosts: a configured jwksUrl may only name an allowlisted Google
// host over https, and redirects off the allowlist are refused, so
// token verification can never be pointed at an attacker JWKS
// (SSRF / key substitution). Audience is required; when
// AllowedDomains is set, the verified email domain (and the hd
// hosted-domain claim, when present) must be listed. Role/group
// claims in the token are never trusted for authorization beyond
// mapping to the one configured caller entry.
const (
	googleIssuer  = "https://accounts.google.com"
	googleJWKSURL = "https://www.googleapis.com/oauth2/v3/certs"
)

// googleHosts are the only hosts a Google JWKS fetch may touch.
var googleHosts = map[string]bool{
	"www.googleapis.com":  true,
	"accounts.google.com": true,
}

// GoogleConfig is one google_identity block. Caller names the
// configured caller entry whose safety rules a verified Google
// subject maps to (default "google"); the subject itself (email,
// else sub) lands in audit. It is never a role the client picks:
// the operator binds the domain/audience to that one caller.
type GoogleConfig struct {
	Audience       string   `json:"audience"`
	AllowedDomains []string `json:"allowedDomains,omitempty"`
	Caller         string   `json:"caller,omitempty"`
	// JWKSURL overrides the fixed Google JWKS endpoint; it must be
	// https on an allowlisted Google host or startup fails.
	JWKSURL string `json:"jwksUrl,omitempty"`
}

// CallerName resolves the caller entry Google subjects map to.
func (c GoogleConfig) CallerName() string {
	if strings.TrimSpace(c.Caller) == "" {
		return "google"
	}
	return strings.TrimSpace(c.Caller)
}

// Validate checks the config shape; problems are startup errors.
func (c GoogleConfig) Validate() error {
	if strings.TrimSpace(c.Audience) == "" {
		return errors.New("google_identity audience is required (the OAuth client id the ID token must be minted for)")
	}
	seen := map[string]bool{}
	for _, d := range c.AllowedDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		if !validDomain(d) {
			return fmt.Errorf("google_identity allowed_domains entry %q is not a domain (e.g. example.com)", d)
		}
		if seen[d] {
			return fmt.Errorf("google_identity allowed_domains entry %q is duplicated", d)
		}
		seen[d] = true
	}
	if c.JWKSURL != "" {
		if err := checkGoogleURL(c.JWKSURL); err != nil {
			return fmt.Errorf("google_identity jwks_url: %w", err)
		}
	}
	return nil
}

func validDomain(d string) bool {
	if d == "" || len(d) > 253 || !strings.Contains(d, ".") ||
		strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") ||
		strings.ContainsAny(d, " \t/@:*?") {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func checkGoogleURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !googleHosts[strings.ToLower(u.Hostname())] || u.User != nil {
		return fmt.Errorf("%q must be an https URL on www.googleapis.com or accounts.google.com (allowlisted Google hosts only)", raw)
	}
	return nil
}

// GoogleVerifier verifies Google ID tokens for one GoogleConfig.
type GoogleVerifier struct {
	cfg      GoogleConfig
	verifier *Verifier
}

// NewGoogleVerifier builds a verifier fetching JWKS only from
// allowlisted Google hosts. client/now may be nil.
func NewGoogleVerifier(cfg GoogleConfig, client *http.Client, now func() time.Time) (*GoogleVerifier, error) {
	jwks := cfg.JWKSURL
	if jwks == "" {
		jwks = googleJWKSURL
	}
	return newGoogleVerifier(cfg, client, now, googleIssuer, jwks, true)
}

// newGoogleVerifier is the test seam: tests point issuer/JWKS at a
// local httptest server with generated keys. Production callers go
// through NewGoogleVerifier, which pins both to Google.
func newGoogleVerifier(cfg GoogleConfig, client *http.Client, now func() time.Time, issuer, jwksURL string, enforceAllowlist bool) (*GoogleVerifier, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if enforceAllowlist {
		// Copy: never mutate a caller-shared client. Redirects may
		// only stay on allowlisted Google https hosts.
		c := *client
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("identity: too many JWKS redirects")
			}
			return checkGoogleURL(req.URL.String())
		}
		client = &c
	}
	v, err := NewVerifier(Config{
		Issuer: issuer, Audience: cfg.Audience, JWKSURL: jwksURL,
		AllowInsecureHTTP: !enforceAllowlist,
	}, client, now)
	if err != nil {
		return nil, err
	}
	return &GoogleVerifier{cfg: cfg, verifier: v}, nil
}

// Verify checks signature/issuer/audience/expiry (via the OIDC
// verifier), then requires a verified email whose domain is
// allowed. Any failure is an error: fail closed, no fallback
// identity.
func (g *GoogleVerifier) Verify(ctx context.Context, token string) (Identity, error) {
	id, err := g.verifier.Verify(ctx, token)
	if err != nil {
		return Identity{}, err
	}
	if !id.EmailVerified || strings.TrimSpace(id.Email) == "" {
		return Identity{}, errors.New("identity: google token has no verified email")
	}
	if len(g.cfg.AllowedDomains) > 0 {
		domain := ""
		if i := strings.LastIndex(id.Email, "@"); i >= 0 {
			domain = strings.ToLower(id.Email[i+1:])
		}
		allowed := map[string]bool{}
		for _, d := range g.cfg.AllowedDomains {
			allowed[strings.ToLower(strings.TrimSpace(d))] = true
		}
		if !allowed[domain] {
			return Identity{}, errors.New("identity: google account domain is not allowed on this listener")
		}
		if hd := strings.ToLower(strings.TrimSpace(id.HostedDomain)); hd != "" && !allowed[hd] {
			return Identity{}, errors.New("identity: google hosted domain is not allowed on this listener")
		}
	}
	return id, nil
}
