package listeneropts

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
)

// UpstreamTLSConfig builds the upstream TLS config for an HTTP-shaped
// listener: trust roots from upstreamCaPem (the trust.ca_file/ca_dir
// bundle injected by the config layer) when set (TLS 1.2 floor),
// nil for system roots otherwise. InsecureSkipVerify is the explicit
// development-only opt-in and conflicts with a CA bundle — setting
// both is an error, never a silent downgrade. A bundle with no
// parseable certificate is an error (fail closed).
func UpstreamTLSConfig(caPEM string, insecureSkipVerify bool) (*tls.Config, error) {
	if strings.TrimSpace(caPEM) == "" {
		if insecureSkipVerify {
			return &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}, nil //nolint:gosec // explicit dev-only opt-in
		}
		return nil, nil // system roots, Go defaults
	}
	// On error the returned config trusts nothing (empty pool), so
	// a caller that ignores the error still fails verification
	// closed instead of falling back to system roots.
	if insecureSkipVerify {
		return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool()},
			errors.New("upstreamCaPem (trust) and upstreamInsecureSkipVerify both set; keep one")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool()},
			errors.New("upstreamCaPem: no certificates parsed")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, nil
}

// ValidateUpstreamCA is the startup check behind UpstreamTLSConfig.
func ValidateUpstreamCA(caPEM string, insecureSkipVerify bool) error {
	_, err := UpstreamTLSConfig(caPEM, insecureSkipVerify)
	return err
}
