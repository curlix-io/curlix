package gateway

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrAgentRevoked is returned when a native agent identity is revoked.
var ErrAgentRevoked = errors.New("gateway: agent identity is revoked")

// ErrAgentAlreadyRegistered is returned when a different agent tries to
// register for an org that already has a serving agent (or an agent id
// already serving a different org). The existing registration is kept.
var ErrAgentAlreadyRegistered = errors.New("gateway: another agent is already registered for this organization")

// ErrSNIOrgRequired is returned on a shared (SNI org resolution) listener
// when the client's SNI is absent or does not resolve to an org. The
// connection is closed instead of falling back to the listener's static
// org, so a client's credentials are never presented to the wrong
// tenant's agent.
var ErrSNIOrgRequired = errors.New("gateway: SNI org resolution is enabled but client SNI did not resolve to an organization")

// RevocationChecker reports whether a native agent identity (org, agent)
// has been revoked. It is the native-path counterpart of the dispatch
// revocation hash (internal/dispatch IsRevoked): cmd wires the same
// shared store in, so a revocation recorded for dispatch also blocks
// native registration and tears down a live native tunnel.
//
// A nil checker (not installed) means no revocation source is configured:
// registration then relies on the mTLS cert / bearer verification alone.
// cmd logs a warning in that configuration; it never silently treats an
// installed-but-erroring checker as "not revoked" at registration time.
type RevocationChecker interface {
	Revoked(ctx context.Context, orgID, agentID string) (bool, error)
}

// RevocationCheckerFunc adapts a function to RevocationChecker.
type RevocationCheckerFunc func(ctx context.Context, orgID, agentID string) (bool, error)

// Revoked implements RevocationChecker.
func (f RevocationCheckerFunc) Revoked(ctx context.Context, orgID, agentID string) (bool, error) {
	return f(ctx, orgID, agentID)
}

// SetRevocationChecker installs the revocation source checked at native
// registration (fail closed on error) and periodically for the life of
// the tunnel (a revoked identity's tunnel is torn down).
func (g *Gateway) SetRevocationChecker(c RevocationChecker) {
	g.revocationChecker = c
}

// SetRevocationCheckInterval overrides how often a live tunnel's identity
// is re-checked against the revocation source (default 30s). Values
// <= 0 disable the periodic re-check (registration is still checked).
func (g *Gateway) SetRevocationCheckInterval(d time.Duration) {
	g.revocationCheckInterval = d
}

// checkRevoked fails closed: a checker error rejects registration, same
// posture as dispatch isRevoked callers.
func (g *Gateway) checkRevoked(ctx context.Context, orgID, agentID string) error {
	if g.revocationChecker == nil {
		return nil
	}
	revoked, err := g.revocationChecker.Revoked(ctx, orgID, agentID)
	if err != nil {
		return fmt.Errorf("gateway: revocation check: %w", err)
	}
	if revoked {
		return ErrAgentRevoked
	}
	return nil
}

// watchRevocation re-checks a live tunnel's identity until the session
// closes. Revoked tears the tunnel down. A transient checker error is
// logged and retried next tick rather than killing every established
// tunnel on a store blip — registration already failed closed, and the
// next successful check still enforces a revocation recorded meanwhile.
func (g *Gateway) watchRevocation(ac *agentConn) {
	if g.revocationChecker == nil || g.revocationCheckInterval <= 0 {
		return
	}
	t := time.NewTicker(g.revocationCheckInterval)
	defer t.Stop()
	for {
		select {
		case <-ac.sess.Closed():
			return
		case <-t.C:
			ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
			revoked, err := g.revocationChecker.Revoked(ctx, ac.orgID, ac.id)
			cancel()
			if err != nil {
				g.log.Warn(fmt.Sprintf("revocation re-check for agent %q (org=%q) failed, will retry: %v", ac.id, ac.orgID, err))
				continue
			}
			if revoked {
				g.log.Warn(fmt.Sprintf("agent %q (org=%q) revoked; tearing down live tunnel", ac.id, ac.orgID))
				ac.sess.Close()
				return
			}
		}
	}
}
