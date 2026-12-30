package nativeproxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/safetyrules"
	"github.com/curlix-io/curlix/internal/statementgate"
	"github.com/curlix-io/curlix/internal/tunnel"
	"github.com/curlix-io/curlix/internal/wasmplugin"
	"github.com/curlix-io/curlix/internal/wire/k8sapi"
)

// serveK8sStream serves one gateway-relayed Kubernetes API proxy stream. Separate from serveStream's
// generic DB-engine dispatch because Kubernetes auth is a bearer token presented per-request rather
// than a one-time login handshake (see k8sapi's package doc) — deps.Engine/deps.Resolver's
// per-connection shapes don't fit, so this builds the k8sapi engine and resolver directly from cfg.
func serveK8sStream(ctx context.Context, st *tunnel.Stream, sess *tunnel.Session, meta tunnel.OpenMeta, cfg config.NativeProxy, logger *slog.Logger) {
	serveK8sStreamGate(ctx, st, sess, meta, cfg, nil, logger)
}

func serveK8sStreamGate(ctx context.Context, st *tunnel.Stream, sess *tunnel.Session, meta tunnel.OpenMeta, cfg config.NativeProxy, gate *statementgate.Gate, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	// k8sAPIListenerClientTLS, not the bare k8sClientTLSConfig it wraps -- despite the name, it
	// covers both the standalone in-cluster listener (RunK8sAPIListener) AND this tunnel-mode
	// stream path: an operator-provided cert/key wins either way, and CURLIX_AGENT_K8S_CLIENT_TLS_SELF_SIGNED
	// falls back to a self-generated cert for deployments (e.g. a Helm install with nativeProxy
	// tunnel mode but k8sApi.enabled=false) that have no other way to provision one. Before this
	// fix, a tunnel-mode "kubernetes" target with only SELF_SIGNED set still hard-failed with
	// "CURLIX_AGENT_K8S_CLIENT_TLS_CERT_PEM/_KEY_PEM is not set" -- the self-signed fallback only ever
	// ran for the standalone listener.
	clientTLS, err := k8sAPIListenerClientTLS(ctx, cfg, logger)
	if err != nil {
		logger.Error(fmt.Sprintf("stream open: target %q is a kubernetes proxy: %v", meta.Target, err))
		return
	}
	resolver := NewHTTPK8sCredentialResolver(cfg)
	if resolver == nil {
		logger.Error(fmt.Sprintf("stream open: target %q is a kubernetes proxy but CURLIX_AGENT_K8S_CREDENTIAL_EXCHANGE_URL is not set", meta.Target))
		return
	}

	dialer := &net.Dialer{Timeout: dialTimeout}
	upstream, err := dialer.DialContext(ctx, "tcp", meta.Addr)
	if err != nil {
		logger.Error(fmt.Sprintf("dial kubernetes API server %s: %v", meta.Addr, err))
		return
	}
	defer upstream.Close()

	// The gateway opened a control-plane session and put its id on OpenMeta (same as the
	// DB-engine path in serveStream): reuse the same tunnel-mode transcript recorder DB
	// sessions get (docs/design/kubernetes-access-broker.md §11.5).
	recorder := newReplayRecorder(meta, cfg)
	defer flushTranscript(recorder, sess, logger)
	defer flushReplayEvents(recorder, sess, logger)
	engine := k8sapi.New(clientTLS)
	if err := attachK8sPolicyFn(engine, cfg, gate); err != nil {
		logger.Error(fmt.Sprintf("stream open: target %q kubernetes Safety Rules: %v", meta.Target, err))
		return
	}
	if err := engine.ProxyInject(ctx, st, upstream, resolver, recorder); err != nil {
		logger.Info(fmt.Sprintf("target %q kubernetes proxy session ended: %v", meta.Target, err))
	}
}

// k8sClientTLSConfig builds the client-facing TLS config shared by serveK8sStream (tunnel mode)
// and RunK8sAPIListener (standalone in-cluster mode) — same cert/key env vars, same validation.
func k8sClientTLSConfig(cfg config.NativeProxy) (*tls.Config, error) {
	if len(cfg.K8sClientTLSCertPEM) == 0 || len(cfg.K8sClientTLSKeyPEM) == 0 {
		return nil, fmt.Errorf("CURLIX_AGENT_K8S_CLIENT_TLS_CERT_PEM/_KEY_PEM is not set")
	}
	cert, err := tls.X509KeyPair(cfg.K8sClientTLSCertPEM, cfg.K8sClientTLSKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("client TLS cert/key: %w", err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

// k8sAPIListenerClientTLS resolves the standalone listener's client-facing TLS: an operator-provided
// cert/key wins (k8sClientTLSConfig, unchanged); otherwise, when K8sClientTLSSelfSigned is set, the
// agent generates (or recovers a previously persisted) self-signed cert itself — the
// CloudFormation/ECS parity path (docs/design/kubernetes-access-broker.md §11.7) that has no
// Helm-style install-time templating to hand one to the container via env vars. Reports the
// resulting cert to the control plane once (best-effort, see certreport.go) so an admin doesn't have
// to manually paste it into the Connectivity panel.
func k8sAPIListenerClientTLS(ctx context.Context, cfg config.NativeProxy, logger *slog.Logger) (*tls.Config, error) {
	if tlsCfg, err := k8sClientTLSConfig(cfg); err == nil {
		return tlsCfg, nil
	} else if !cfg.K8sClientTLSSelfSigned {
		return nil, err
	}
	certPEM, keyPEM, err := ensureSelfSignedCert(ctx, "/var/lib/gateway/k8sapi-tls", cfg.K8sClientTLSSecretARN)
	if err != nil {
		return nil, fmt.Errorf("self-signed k8s API listener cert: %w", err)
	}
	cert, err := tlsCertificateFromPEM(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("self-signed k8s API listener cert: %w", err)
	}
	logger.Warn("using a SELF-SIGNED k8s API listener cert (CURLIX_AGENT_K8S_CLIENT_TLS_SELF_SIGNED). " +
		"Register it with an admin (Administration -> Connectivity) for real client-side verification, " +
		"or provide CURLIX_AGENT_K8S_CLIENT_TLS_CERT_PEM/_KEY_PEM for a cert you already trust.")
	go reportListenerCert(ctx, cfg, "kubernetes", certPEM, logger)
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

// RunK8sAPIListener binds cfg.K8sAPIListenAddr and serves kubectl directly against
// cfg.K8sAPIUpstreamAddr — the governed-access-parity path (docs/design/kubernetes-access-broker.md
// §11.1): when this agent runs *inside* the cluster it grants access to, it serves that cluster's
// API directly instead of tunneling out to a shared gateway and back in. Blocks until ctx is
// cancelled or the listener fails. Independent of NativeProxy.Mode/RunTunnel/RunListener — those are
// for the native DB wire proxy only.
func RunK8sAPIListener(ctx context.Context, cfg config.NativeProxy, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.ListenerOptionsErr != nil {
		return cfg.ListenerOptionsErr
	}
	name, opts := k8sListenerOpts(cfg)
	if err := rejectHTTPOnlyOpts(name, opts); err != nil {
		return fmt.Errorf("k8s API listener: %w", err)
	}
	// downstream_tls on the listener is an alternative cert source
	// to the client_tls_* settings; when set it wins and the pair is
	// loaded exactly once, here.
	clientTLS, err := opts.ValidateAndTLS(cfg.K8sAPIListenAddr)
	if err != nil {
		return fmt.Errorf("k8s API listener: %w", err)
	}
	if opts.DownstreamTLS == nil {
		clientTLS, err = k8sAPIListenerClientTLS(ctx, cfg, logger)
		if err != nil {
			return fmt.Errorf("k8s API listener: %w", err)
		}
	}
	resolver := NewHTTPK8sCredentialResolver(cfg)
	if resolver == nil {
		return fmt.Errorf("k8s API listener: CURLIX_AGENT_K8S_CREDENTIAL_EXCHANGE_URL is not set")
	}
	// Validate the effective policy and build/clone its gate once
	// at startup, not per connection: a built override gate owns
	// the approver API and pending queue every connection shares.
	gate, _, err := prepareK8sGate(ctx, cfg, nil, nil, logger)
	if err != nil {
		return fmt.Errorf("k8s API listener: %w", err)
	}
	upstreamAddr := cfg.K8sAPIUpstreamAddr
	if upstreamAddr == "" {
		upstreamAddr = "kubernetes.default.svc:443"
	}

	ln, err := bindListener(opts, cfg.K8sAPIListenAddr)
	if err != nil {
		return fmt.Errorf("k8s API listener: %w", err)
	}
	logger.Info(fmt.Sprintf("k8s API listener %s -> %s (in-cluster, no gateway hop)", cfg.K8sAPIListenAddr, upstreamAddr))
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	dialer := &net.Dialer{Timeout: dialTimeout}
	for {
		client, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer client.Close()
			upstream, err := dialer.DialContext(ctx, "tcp", upstreamAddr)
			if err != nil {
				logger.Error(fmt.Sprintf("dial kubernetes API server %s: %v", upstreamAddr, err))
				return
			}
			defer upstream.Close()
			engine := k8sapi.New(clientTLS)
			if err := attachK8sPolicyFn(engine, cfg, gate); err != nil {
				logger.Error(fmt.Sprintf("k8s API proxy Safety Rules: %v", err))
				return
			}
			recorder := newHTTPReplayRecorder(cfg, "kubernetes")
			defer flushHTTPTranscript(ctx, recorder, logger)
			if err := engine.ProxyInject(ctx, client, upstream, resolver, recorder); err != nil {
				logger.Info(fmt.Sprintf("k8s API proxy session ended: %v", err))
			}
		}()
	}
}

// k8sListenerOpts resolves the Kubernetes listener's options entry.
func k8sListenerOpts(cfg config.NativeProxy) (string, listeneropts.Options) {
	name := cfg.K8sListenerName
	if name == "" {
		name = "kubernetes"
	}
	return name, cfg.ListenerOptions[name]
}

// prepareK8sGate validates the effective Kubernetes policy and
// returns the one gate every connection/stream shares: the shared
// gate cloned with the listener override/labels, or a gate built
// once from the global approver fields when no shared gate exists
// (its approver API is served here, exactly once). A policy-free,
// label-free listener gets a nil gate and is unchanged.
func prepareK8sGate(ctx context.Context, cfg config.NativeProxy, gate *statementgate.Gate, plugins *wasmplugin.Set, logger *slog.Logger) (*statementgate.Gate, safetyrules.Policy, error) {
	name, opts := k8sListenerOpts(cfg)
	if err := rejectHTTPOnlyOpts(name, opts); err != nil {
		return nil, safetyrules.Policy{}, err
	}
	policy, err := effectiveListenerPolicy(cfg, opts)
	if err != nil {
		return nil, safetyrules.Policy{}, err
	}
	if policy.Empty() && len(opts.Labels) == 0 {
		return nil, policy, nil
	}
	if gate == nil {
		// An approver-only statementGate block (no thresholds or
		// global rules) is the base for a per-listener override
		// gate; buildStatementGate rejects it standalone, so only
		// build the shared gate when global policy, recording,
		// plugins, or fleet settings actually need it.
		// effectiveListenerPolicy above already parsed the gate
		// JSON, so this re-parse cannot fail.
		base, _ := globalGateConfig(cfg)
		fleetSettings, err := config.FleetSettings()
		if err != nil {
			return nil, safetyrules.Policy{}, err
		}
		if base.HoldAt > 0 || base.BlockAt > 0 || len(base.Rules) > 0 ||
			cfg.RecordingJSON != "" || plugins.HasSafetyRule() || fleetSettings != nil {
			gate, err = buildStatementGate(ctx, cfg, logger, plugins)
			if err != nil {
				return nil, safetyrules.Policy{}, err
			}
		}
	}
	clone, built, err := listenerGate(ctx, gate, cfg, opts, logger)
	if err != nil {
		return nil, safetyrules.Policy{}, err
	}
	if built {
		serveBuiltApprover(ctx, clone, logger)
	}
	return clone, policy, nil
}

// attachK8sPolicy wires the prepared gate (see prepareK8sGate) and
// the effective policy into one connection's engine. It never
// builds a gate: per-connection construction would split the
// pending queue and rebind the approver API.
// attachK8sPolicyFn is a test seam: prepareK8sGate validated the
// policy at startup, so a per-connection attach failure is
// defensive only (and still fails closed: no proxying).
var attachK8sPolicyFn = attachK8sPolicy

func attachK8sPolicy(engine *k8sapi.Engine, cfg config.NativeProxy, gate *statementgate.Gate) error {
	_, opts := k8sListenerOpts(cfg)
	policy, err := effectiveListenerPolicy(cfg, opts)
	if err != nil {
		return err
	}
	if policy.Empty() && len(opts.Labels) == 0 {
		return nil
	}
	engine.SetPolicy(policy, opts.Labels, gate)
	return nil
}
