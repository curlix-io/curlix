// Package identity verifies OIDC-issued JWTs for agent listeners, using
// only the standard library: OIDC discovery, JWKS fetching/caching, and
// RS256/384/512 + ES256/384 signature verification. A verified token
// yields a subject and group claims; callers map required groups to
// their safety rules (RBAC). Verification fails closed on any error:
// unknown key, bad signature, wrong issuer/audience, or expired token.
package identity

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Config is one OIDC issuer trust for a caller identity.
type Config struct {
	Issuer     string   `json:"issuer"`               // e.g. https://idp.example.com
	Audience   string   `json:"audience,omitempty"`   // required aud value when set
	JWKSURL    string   `json:"jwksUrl,omitempty"`    // override; default via discovery
	Groups     []string `json:"groups,omitempty"`     // any-of required groups; empty = any verified subject
	GroupClaim string   `json:"groupClaim,omitempty"` // default "groups"
	// AllowInsecureHTTP permits http:// issuers (local development/tests).
	AllowInsecureHTTP bool `json:"allowInsecureHttp,omitempty"`
}

// Validate checks the config shape; problems are startup errors.
func (c Config) Validate() error {
	u, err := url.Parse(strings.TrimSpace(c.Issuer))
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(c.AllowInsecureHTTP && u.Scheme == "http")) {
		return fmt.Errorf("oidc issuer %q must be an https URL (http only with allowInsecureHttp)", c.Issuer)
	}
	if c.JWKSURL != "" {
		j, err := url.Parse(c.JWKSURL)
		if err != nil || j.Host == "" || (j.Scheme != "https" && !(c.AllowInsecureHTTP && j.Scheme == "http")) {
			return fmt.Errorf("oidc jwksUrl %q must be an https URL", c.JWKSURL)
		}
	}
	return nil
}

// Identity is a verified token's subject and groups.
type Identity struct {
	Subject string
	Email   string
	Groups  []string
	Issuer  string
	// EmailVerified / HostedDomain carry the email_verified and hd
	// claims (Google ID tokens set both). Absent claims leave them
	// false/empty; consumers that require them fail closed.
	EmailVerified bool
	HostedDomain  string
}

// HasAnyGroup reports whether the identity is in any of groups.
// An empty requirement list is satisfied by any verified identity.
func (id Identity) HasAnyGroup(groups []string) bool {
	if len(groups) == 0 {
		return true
	}
	for _, want := range groups {
		for _, have := range id.Groups {
			if want == have {
				return true
			}
		}
	}
	return false
}

// Verifier verifies tokens for one Config, caching JWKS keys.
type Verifier struct {
	cfg    Config
	client *http.Client
	now    func() time.Time

	mu      sync.Mutex
	keys    map[string]crypto.PublicKey
	jwksURL string
	fetched time.Time
}

// NewVerifier builds a Verifier. client/now may be nil (defaults).
func NewVerifier(cfg Config, client *http.Client, now func() time.Time) (*Verifier, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if now == nil {
		now = time.Now
	}
	return &Verifier{cfg: cfg, client: client, now: now}, nil
}

const jwksCacheTTL = 10 * time.Minute

// Verify checks signature, issuer, audience, and time claims, then the
// configured group requirement. The raw token is never logged.
func (v *Verifier) Verify(ctx context.Context, token string) (Identity, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Identity{}, errors.New("identity: malformed JWT")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := decodeSegment(parts[0], &header); err != nil {
		return Identity{}, fmt.Errorf("identity: bad JWT header: %w", err)
	}
	var claims map[string]any
	if err := decodeSegment(parts[1], &claims); err != nil {
		return Identity{}, fmt.Errorf("identity: bad JWT claims: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Identity{}, errors.New("identity: bad JWT signature encoding")
	}
	key, err := v.key(ctx, header.Kid)
	if err != nil {
		return Identity{}, err
	}
	if err := verifySignature(header.Alg, key, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return Identity{}, err
	}
	now := v.now()
	iss, _ := claims["iss"].(string)
	if strings.TrimSuffix(iss, "/") != strings.TrimSuffix(v.cfg.Issuer, "/") {
		return Identity{}, errors.New("identity: issuer mismatch")
	}
	if v.cfg.Audience != "" && !audienceMatches(claims["aud"], v.cfg.Audience) {
		return Identity{}, errors.New("identity: audience mismatch")
	}
	if exp, ok := numericClaim(claims, "exp"); !ok || now.Unix() >= exp {
		return Identity{}, errors.New("identity: token expired or missing exp")
	}
	if nbf, ok := numericClaim(claims, "nbf"); ok && now.Unix() < nbf {
		return Identity{}, errors.New("identity: token not yet valid")
	}
	sub, _ := claims["sub"].(string)
	if strings.TrimSpace(sub) == "" {
		return Identity{}, errors.New("identity: token missing sub")
	}
	claim := v.cfg.GroupClaim
	if claim == "" {
		claim = "groups"
	}
	id := Identity{Subject: sub, Issuer: iss, Groups: stringList(claims[claim])}
	id.Email, _ = claims["email"].(string)
	id.EmailVerified, _ = claims["email_verified"].(bool)
	if s, ok := claims["email_verified"].(string); ok && s == "true" {
		id.EmailVerified = true
	}
	id.HostedDomain, _ = claims["hd"].(string)
	if !id.HasAnyGroup(v.cfg.Groups) {
		return Identity{}, errors.New("identity: subject is not in a required group")
	}
	return id, nil
}

func decodeSegment(seg string, out any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func numericClaim(claims map[string]any, name string) (int64, bool) {
	f, ok := claims[name].(float64)
	return int64(f), ok
}

func audienceMatches(aud any, want string) bool {
	for _, a := range stringList(aud) {
		if a == want {
			return true
		}
	}
	return false
}

// stringList accepts a JSON string or array of strings.
func stringList(v any) []string {
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func verifySignature(alg string, key crypto.PublicKey, signingInput, sig []byte) error {
	switch alg {
	case "RS256", "RS384", "RS512":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("identity: key type does not match RS alg")
		}
		hash, sum := hashFor(alg, signingInput)
		if err := rsa.VerifyPKCS1v15(pub, hash, sum, sig); err != nil {
			return errors.New("identity: signature verification failed")
		}
		return nil
	case "ES256", "ES384":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("identity: key type does not match ES alg")
		}
		_, sum := hashFor(alg, signingInput)
		if len(sig)%2 != 0 {
			return errors.New("identity: bad ECDSA signature length")
		}
		r := new(big.Int).SetBytes(sig[:len(sig)/2])
		s := new(big.Int).SetBytes(sig[len(sig)/2:])
		if !ecdsa.Verify(pub, sum, r, s) {
			return errors.New("identity: signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("identity: unsupported alg %q", alg)
	}
}

func hashFor(alg string, input []byte) (crypto.Hash, []byte) {
	switch alg {
	case "RS384", "ES384":
		sum := sha512.Sum384(input)
		return crypto.SHA384, sum[:]
	case "RS512":
		sum := sha512.Sum512(input)
		return crypto.SHA512, sum[:]
	default:
		sum := sha256.Sum256(input)
		return crypto.SHA256, sum[:]
	}
}

// key returns the JWKS key for kid, refreshing the cache when stale or
// when the kid is unknown (key rotation).
func (v *Verifier) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.keys[kid]; ok && v.now().Sub(v.fetched) < jwksCacheTTL {
		return k, nil
	}
	if err := v.refreshLocked(ctx); err != nil {
		return nil, err
	}
	k, ok := v.keys[kid]
	if !ok {
		// Single-key JWKS with no kid on the token is common in dev IdPs.
		if kid == "" && len(v.keys) == 1 {
			for _, only := range v.keys {
				return only, nil
			}
		}
		return nil, errors.New("identity: unknown signing key")
	}
	return k, nil
}

func (v *Verifier) refreshLocked(ctx context.Context) error {
	jwksURL := v.cfg.JWKSURL
	if jwksURL == "" {
		jwksURL = v.jwksURL
	}
	if jwksURL == "" {
		discovery := strings.TrimSuffix(v.cfg.Issuer, "/") + "/.well-known/openid-configuration"
		var doc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := v.getJSON(ctx, discovery, &doc); err != nil {
			return fmt.Errorf("identity: OIDC discovery: %w", err)
		}
		if doc.JWKSURI == "" {
			return errors.New("identity: discovery document has no jwks_uri")
		}
		if doc.Issuer != "" && strings.TrimSuffix(doc.Issuer, "/") != strings.TrimSuffix(v.cfg.Issuer, "/") {
			return errors.New("identity: discovery issuer mismatch")
		}
		jwksURL = doc.JWKSURI
		v.jwksURL = jwksURL
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := v.getJSON(ctx, jwksURL, &set); err != nil {
		return fmt.Errorf("identity: JWKS fetch: %w", err)
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		pub, err := parseJWK(k.Kty, k.N, k.E, k.Crv, k.X, k.Y)
		if err != nil {
			continue // skip unusable keys; a token needing one fails closed
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return errors.New("identity: JWKS has no usable keys")
	}
	v.keys = keys
	v.fetched = v.now()
	return nil
}

func parseJWK(kty, n, e, crv, x, y string) (crypto.PublicKey, error) {
	decode := func(s string) (*big.Int, error) {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return nil, err
		}
		return new(big.Int).SetBytes(b), nil
	}
	switch kty {
	case "RSA":
		modulus, err := decode(n)
		if err != nil {
			return nil, err
		}
		exp, err := decode(e)
		if err != nil || !exp.IsInt64() || exp.Int64() < 3 {
			return nil, errors.New("identity: bad RSA exponent")
		}
		return &rsa.PublicKey{N: modulus, E: int(exp.Int64())}, nil
	case "EC":
		var curve elliptic.Curve
		switch crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return nil, fmt.Errorf("identity: unsupported EC curve %q", crv)
		}
		xv, err := decode(x)
		if err != nil {
			return nil, err
		}
		yv, err := decode(y)
		if err != nil {
			return nil, err
		}
		if !curve.IsOnCurve(xv, yv) {
			return nil, errors.New("identity: EC key not on curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: xv, Y: yv}, nil
	default:
		return nil, fmt.Errorf("identity: unsupported kty %q", kty)
	}
}

func (v *Verifier) getJSON(ctx context.Context, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", rawURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}
