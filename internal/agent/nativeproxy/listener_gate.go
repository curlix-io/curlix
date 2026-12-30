package nativeproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"github.com/curlix-io/curlix/internal/config"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/safetyrules"
	"github.com/curlix-io/curlix/internal/statementgate"
)

// rejectHTTPOnlyOpts fails closed on knobs that do not apply to
// native database / Kubernetes listeners. Credential pools rotate
// agent-held static credentials (http/mcp/ssh); database and
// Kubernetes upstream identity is per-session and must never be
// pooled or replaced by a shared credential.
func rejectHTTPOnlyOpts(name string, opts listeneropts.Options) error {
	if opts.IdentityHeader != "" || opts.CallerTokenHeader != "" || len(opts.PassthroughUsers) > 0 {
		return fmt.Errorf("listener %q: identity_header/caller_token header/passthrough_users apply to http/mcp listeners only", name)
	}
	if opts.GoogleIdentity != nil {
		return fmt.Errorf("listener %q: google_identity applies to http/mcp listeners only", name)
	}
	if opts.MaskOverride != nil {
		return fmt.Errorf("listener %q: mask_override applies to http/mcp listeners only (database/Kubernetes masking is the global mask)", name)
	}
	if opts.CredentialPool != nil {
		return fmt.Errorf("listener %q: credential_pool applies to http/mcp/ssh listeners only (database/Kubernetes upstream identity is per-session, never pooled)", name)
	}
	return nil
}

// globalGateConfig parses the statement-gate JSON without the
// "needs thresholds or rules" validation, so approver fields are
// available as the base for a per-listener override gate.
func globalGateConfig(cfg config.NativeProxy) (statementgate.Config, error) {
	var out statementgate.Config
	if strings.TrimSpace(cfg.StatementGateJSON) == "" {
		return out, nil
	}
	if err := json.Unmarshal([]byte(cfg.StatementGateJSON), &out); err != nil {
		return out, fmt.Errorf("statement gate config: %w", err)
	}
	return out, nil
}

// listenerGate returns the gate for one listener: the shared gate
// cloned with the listener's tighten-only policy override and
// context labels. With no shared gate, an override builds its own
// gate from the global approver fields; the caller serves its
// approver API when built is true.
func listenerGate(ctx context.Context, gate *statementgate.Gate, cfg config.NativeProxy, opts listeneropts.Options, logger *slog.Logger) (out *statementgate.Gate, built bool, err error) {
	if opts.PolicyOverride == nil && len(opts.Labels) == 0 {
		return gate, false, nil
	}
	if gate != nil {
		clone, err := gate.WithListener(opts.PolicyOverride, opts.Labels, statementgate.Config{})
		return clone, false, err
	}
	base, err := globalGateConfig(cfg)
	if err != nil {
		return nil, false, err
	}
	clone, err := gate.WithListener(opts.PolicyOverride, opts.Labels, base)
	if err != nil {
		return nil, false, err
	}
	if clone != nil {
		if logger != nil {
			logger.Info("per-listener Safety Rule policy enabled", "labels", opts.Labels)
		}
		return clone, true, nil
	}
	return nil, false, nil
}

// serveBuiltApprover starts the approver API for a gate built by
// listenerGate (the shared gate's approver is already served by
// buildStatementGate).
func serveBuiltApprover(ctx context.Context, gate *statementgate.Gate, logger *slog.Logger) {
	if gate == nil || !gate.HasApprover() {
		return
	}
	go func() {
		if err := gate.ServeApprover(ctx); err != nil && ctx.Err() == nil && logger != nil {
			logger.Error("statement gate approver API failed", "error", err)
		}
	}()
}

// effectiveListenerPolicy is the global gate policy merged with a
// listener's tighten-only override (Kubernetes engine wiring).
func effectiveListenerPolicy(cfg config.NativeProxy, opts listeneropts.Options) (safetyrules.Policy, error) {
	base, err := globalGateConfig(cfg)
	if err != nil {
		return safetyrules.Policy{}, err
	}
	global := safetyrules.Policy{Mode: base.Mode, Rules: base.Rules}
	return opts.EffectivePolicy(global)
}
