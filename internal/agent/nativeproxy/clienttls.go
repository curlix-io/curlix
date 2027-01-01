package nativeproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/wire"
	"github.com/curlix-io/curlix/internal/wire/mongo"
	"github.com/curlix-io/curlix/internal/wire/mssql"
	"github.com/curlix-io/curlix/internal/wire/mysql"
	"github.com/curlix-io/curlix/internal/wire/postgres"
)

// buildClientTLSConfig assembles the TLS config used to terminate native-client TLS. It returns
// (nil, nil) when client TLS is not configured (the proxy then declines SSL). A provided
// cert+key wins; otherwise CURLIX_AGENT_CLIENT_TLS_SELF_SIGNED generates an ephemeral cert for dev.
func buildClientTLSConfig(cfg config.NativeProxy, logger *slog.Logger) (*tls.Config, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if len(cfg.ClientTLSCertPEM) > 0 && len(cfg.ClientTLSKeyPEM) > 0 {
		cert, err := tls.X509KeyPair(cfg.ClientTLSCertPEM, cfg.ClientTLSKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("client TLS: bad cert/key pair: %w", err)
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
	}
	if cfg.ClientTLSSelfSigned {
		cert, err := generateSelfSignedCert()
		if err != nil {
			return nil, fmt.Errorf("client TLS: self-signed cert: %w", err)
		}
		logger.Warn("using an EPHEMERAL self-signed client TLS cert " +
			"(CURLIX_AGENT_CLIENT_TLS_SELF_SIGNED). Clients must connect with sslmode=require (no verify). " +
			"Provide CURLIX_AGENT_CLIENT_TLS_CERT_FILE/_KEY_FILE for a trusted cert in production.")
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
	}
	return nil, nil
}

// listenerClientTLSConfig is RunListener's (agent-hosted, single-target mode) counterpart to
// buildClientTLSConfig, adding persistence + control-plane self-reporting for the self-signed case
// (docs/design/kubernetes-access-broker.md §11.7): unlike RunTunnel, RunListener's cert is what an
// admin pins directly via wire_listener_ca_pem, so regenerating a fresh ephemeral one on every
// restart (buildClientTLSConfig's existing behavior) would silently invalidate that pinning on every
// redeploy. Delegates to buildClientTLSConfig unchanged for the operator-provided-cert and
// TLS-not-configured cases; only the self-signed branch differs.
func listenerClientTLSConfig(ctx context.Context, cfg config.NativeProxy, logger *slog.Logger) (*tls.Config, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if len(cfg.ClientTLSCertPEM) > 0 && len(cfg.ClientTLSKeyPEM) > 0 || !cfg.ClientTLSSelfSigned {
		return buildClientTLSConfig(cfg, logger)
	}
	certPEM, keyPEM, err := ensureSelfSignedCert(ctx, "/var/lib/gateway/wire-listener-tls", cfg.ClientTLSSecretARN)
	if err != nil {
		return nil, fmt.Errorf("client TLS: self-signed cert: %w", err)
	}
	cert, err := tlsCertificateFromPEM(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("client TLS: self-signed cert: %w", err)
	}
	logger.Warn("using a self-signed client TLS cert (CURLIX_AGENT_CLIENT_TLS_SELF_SIGNED). " +
		"Clients must connect with sslmode=require (no verify) unless an admin registers this cert " +
		"(Administration -> Connectivity) for real verification.")
	go reportListenerCert(ctx, cfg, cfg.DBType, certPEM, logger)
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

// generateSelfSignedCert mints a short-lived in-memory ECDSA P-256 self-signed certificate suitable
// for local/dev TLS termination (clients use sslmode=require, which does not verify the chain).
var (
	generateECKey     = ecdsa.GenerateKey
	randInt           = rand.Int
	createCertificate = x509.CreateCertificate
	marshalECKey      = x509.MarshalECPrivateKey
)

func generateSelfSignedCert() (tls.Certificate, error) {
	certPEM, keyPEM, err := generateSelfSignedCertPEM()
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// generateSelfSignedCertPEM is generateSelfSignedCert's PEM-returning counterpart, needed wherever
// the raw bytes must be persisted (certstore, see certpersist.go) or reported to the control plane
// (see certreport.go) rather than only loaded into an in-memory tls.Certificate.
func generateSelfSignedCertPEM() (certPEM, keyPEM []byte, err error) {
	key, err := generateECKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randInt(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "curlix-agent"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "curlix-agent"},
	}
	der, err := createCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := marshalECKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// engineFactory returns an engine selector that builds the Postgres, MySQL and Mongo engines with
// client-TLS termination when clientTLS is non-nil (needed for credential injection, where the
// client sends a session token). orgID scopes mask.Column.ObjectID for path-/table-aware masking
// labels (see internal/pathlabel); MySQL resolves it from its column-definition packets and Mongo
// resolves it by correlating each find/aggregate/getMore request's collection with its reply (see
// internal/wire/mongo package doc). Postgres resolves it too, but only when pgCatalog is non-nil
// (CURLIX_AGENT_POSTGRES_CATALOG_DSN configured — see buildPostgresCatalogResolver and REDACTION.md's
// "Postgres table-identity resolution" design notes); pgCatalog is shared across every Postgres
// connection this agent serves so its per-database OID cache persists for the agent's lifetime,
// not just one session.
// sampleCollector matches trafficsampler.Buffer's Observe method — kept as a local interface, same
// as each wire engine's own sampleCollector, so this package doesn't need to import
// internal/pathlabel/trafficsampler just for a method set. nil disables it, the safe no-op every
// wire engine's WithSampleCollector already treats it as.
type sampleCollector interface {
	Observe(objectID, fieldPath, value string)
}

// engineFactory returns an engine selector that builds the Postgres, MySQL and Mongo engines with
// client-TLS termination when clientTLS is non-nil (needed for credential injection, where the
// client sends a session token). orgID scopes mask.Column.ObjectID for path-/table-aware masking
// labels (see internal/pathlabel); MySQL resolves it from its column-definition packets and Mongo
// resolves it by correlating each find/aggregate/getMore request's collection with its reply (see
// internal/wire/mongo package doc). Postgres resolves it too, but only when pgCatalog is non-nil
// (CURLIX_AGENT_POSTGRES_CATALOG_DSN configured — see buildPostgresCatalogResolver and REDACTION.md's
// "Postgres table-identity resolution" design notes); pgCatalog is shared across every Postgres
// connection this agent serves so its per-database OID cache persists for the agent's lifetime,
// not just one session. collector, when non-nil, feeds every free-text field's pre-mask value into
// a traffic-sampled AI classifier buffer (internal/pathlabel/trafficsampler) instead of requiring a
// second, dedicated read-only DSN to sample from (see docs/AI_PATH_LABELLING_DESIGN.md §5.2) — wired
// on every engine, though it only ever fires where ObjectID resolution is already configured (same
// gate WithOrgID/WithCatalogResolver already apply).
func engineFactory(clientTLS *tls.Config, orgID string, pgCatalog *postgres.CatalogResolver, collector sampleCollector, strictMasking bool) func(string) (wire.Engine, error) {
	return engineFactoryWithGate(clientTLS, orgID, pgCatalog, collector, strictMasking, nil, nil)
}

// engineFactoryWithGate additionally wires the statement gate into
// every native engine: SQL statements (Postgres/MySQL/MSSQL) and
// MongoDB commands (write/delete held, reads scored).
func engineFactoryWithGate(clientTLS *tls.Config, orgID string, pgCatalog *postgres.CatalogResolver, collector sampleCollector, strictMasking bool, gate *statementgate.Gate, clf *mask.Classifier) func(string) (wire.Engine, error) {
	return func(dbType string) (wire.Engine, error) {
		switch dbType {
		case "postgres", "postgresql":
			var e *postgres.Engine
			if clientTLS != nil {
				e = postgres.NewWithClientTLS(clientTLS)
			} else {
				e = postgres.New()
			}
			if pgCatalog != nil {
				e = e.WithOrgID(orgID).WithCatalogResolver(pgCatalog)
			}
			return e.WithSampleCollector(collector).WithStrictMasking(strictMasking).WithStatementGate(gate).WithClassifier(clf), nil
		case "mysql":
			var e *mysql.Engine
			if clientTLS != nil {
				e = mysql.NewWithClientTLS(clientTLS)
			} else {
				e = mysql.New()
			}
			return e.WithOrgID(orgID).WithSampleCollector(collector).WithStrictMasking(strictMasking).WithStatementGate(gate).WithClassifier(clf), nil
		case "mssql":
			return mssql.New().WithClientTLS(clientTLS).WithStrictMasking(strictMasking).WithStatementGate(gate).WithClassifier(clf), nil
		case "mongodb", "mongo":
			var e *mongo.Engine
			if clientTLS != nil {
				e = mongo.NewWithClientTLS(clientTLS)
			} else {
				e = mongo.New()
			}
			return e.WithOrgID(orgID).WithSampleCollector(collector).WithStrictMasking(strictMasking).WithStatementGate(gate), nil
		default:
			return nil, fmt.Errorf("unsupported db type %q (want postgres|mysql|mongodb|mssql)", dbType)
		}
	}
}

// buildPostgresCatalogResolver returns a shared CatalogResolver when cfg.PostgresCatalogDSN is set,
// or nil otherwise (leaving Postgres's ObjectID unresolved, the safe no-op this package has always
// had). A malformed DSN is a startup-time configuration error, not a best-effort fallback — unlike
// the lookups it enables, which degrade silently per-call (see CatalogResolver.Resolve).
func buildPostgresCatalogResolver(cfg config.NativeProxy) (*postgres.CatalogResolver, error) {
	if cfg.PostgresCatalogDSN == "" {
		return nil, nil
	}
	cred, err := postgres.ParseCatalogDSN(cfg.PostgresCatalogDSN)
	if err != nil {
		return nil, fmt.Errorf("CURLIX_AGENT_POSTGRES_CATALOG_DSN: %w", err)
	}
	return postgres.NewCatalogResolver(cred), nil
}

// logPostgresCatalogMode notes when Postgres table-identity resolution (PathOverlay support for
// the Postgres wire proxy) is active, mirroring logClientTLSMode/logCredentialMode/
// logUpstreamTLSMode's pattern of surfacing an optional feature's on/off state at startup.
func logPostgresCatalogMode(cfg config.NativeProxy, pgCatalog *postgres.CatalogResolver, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	if pgCatalog == nil {
		return
	}
	note := ""
	if cfg.PathLabelURL == "" {
		note = " (CURLIX_AGENT_PATH_LABEL_URL is not set, so PathOverlay itself is not yet in the masking chain — this only prepares identity resolution for when it is)"
	}
	logger.Info(fmt.Sprintf("Postgres table-identity resolution ENABLED (CURLIX_AGENT_POSTGRES_CATALOG_DSN)%s.", note))
}
