package config

import (
	"encoding/json"
	"fmt"

	"github.com/curlix-io/curlix/internal/safetyrules"
)

// marshalSQLListeners resolves agent.sqlListeners secret refs and
// encodes the listeners as JSON for CURLIX_AGENT_SQL_LISTENERS
// (parsed and validated by internal/sqllistener at startup). The
// value contains tokens/passwords, so the key is treated as secret
// everywhere (see isSecretKey). See docs/sql-listeners.md.
func marshalSQLListeners(cfg nestedConfig) (string, error) {
	resolve := func(ref *secretRef, source string) (string, error) {
		if ref == nil {
			return "", nil
		}
		v, err := ref.resolve()
		if err != nil {
			return "", fmt.Errorf("%s: %w", source, err)
		}
		return v, nil
	}
	type masking struct {
		Enabled     *bool          `json:"enabled,omitempty"`
		Entities    []string       `json:"entities,omitempty"`
		Fields      []string       `json:"fields,omitempty"`
		Anonymizers map[string]any `json:"anonymizers,omitempty"`
	}
	type gate struct {
		Mode           string             `json:"mode,omitempty"`
		Rules          []safetyrules.Rule `json:"rules,omitempty"`
		HoldAt         int                `json:"holdAt,omitempty"`
		BlockAt        int                `json:"blockAt,omitempty"`
		ApproverToken  string             `json:"approverToken,omitempty"`
		ApproverListen string             `json:"approverListen,omitempty"`
		ApprovalTTL    string             `json:"approvalTtl,omitempty"`
		MaxPending     int                `json:"maxPending,omitempty"`
	}
	type listener struct {
		Name                       string  `json:"name"`
		Dialect                    string  `json:"dialect"`
		Listen                     string  `json:"listen"`
		Upstream                   string  `json:"upstream"`
		ClientToken                string  `json:"clientToken"`
		UpstreamUser               string  `json:"upstreamUser,omitempty"`
		UpstreamPassword           string  `json:"upstreamPassword,omitempty"`
		UpstreamToken              string  `json:"upstreamToken,omitempty"`
		UpstreamDatabase           string  `json:"upstreamDatabase,omitempty"`
		WriteAction                string  `json:"writeAction,omitempty"`
		Masking                    masking `json:"masking,omitempty"`
		StatementGate              *gate   `json:"statementGate,omitempty"`
		MaxRequestBytes            int64   `json:"maxRequestBytes,omitempty"`
		MaxResponseBytes           int64   `json:"maxResponseBytes,omitempty"`
		UpstreamTimeout            string  `json:"upstreamTimeout,omitempty"`
		UpstreamInsecureSkipVerify bool    `json:"upstreamInsecureSkipVerify,omitempty"`
	}
	out := make([]listener, 0, len(cfg.Agent.SQLListeners))
	for i, l := range cfg.Agent.SQLListeners {
		src := fmt.Sprintf("agent.sqlListeners[%d]", i)
		maskEntities, anonymizers, err := listenerMasking(cfg, l.Masking.Entities, l.Masking.Rules, src+".masking.rules")
		if err != nil {
			return "", err
		}
		entry := listener{
			Name: l.Name, Dialect: l.Dialect, Listen: l.Listen, Upstream: l.Upstream,
			UpstreamUser: l.UpstreamUser, UpstreamDatabase: l.UpstreamDatabase,
			WriteAction: l.WriteAction, UpstreamTimeout: l.UpstreamTimeout,
			Masking: masking{Enabled: l.Masking.Enabled, Entities: maskEntities, Fields: l.Masking.Fields, Anonymizers: anonymizers},
		}
		if entry.ClientToken, err = resolve(l.ClientToken, src+".clientToken"); err != nil {
			return "", err
		}
		if entry.UpstreamPassword, err = resolve(l.UpstreamPassword, src+".upstreamPassword"); err != nil {
			return "", err
		}
		if entry.UpstreamToken, err = resolve(l.UpstreamToken, src+".upstreamToken"); err != nil {
			return "", err
		}
		if l.StatementGate != nil {
			pol, err := rulePolicyYAML(l.StatementGate.Mode, l.StatementGate.Rules, src+".statementGate")
			if err != nil {
				return "", err
			}
			if pol.HasHoldFor(safetyrules.TypeTable, safetyrules.TypePII, safetyrules.TypeMetadata) &&
				(l.StatementGate.ApproverToken == nil || l.StatementGate.ApproverListen == "") {
				return "", fmt.Errorf("%s.statementGate.rules: a hold Safety Rule needs approverToken and approverListen so a human can decide", src)
			}
			g := &gate{ApproverListen: l.StatementGate.ApproverListen, ApprovalTTL: l.StatementGate.ApprovalTTL, Rules: pol.Rules}
			if l.StatementGate.Mode != "" {
				g.Mode = pol.Mode
			}
			if l.StatementGate.HoldAt != nil {
				g.HoldAt = *l.StatementGate.HoldAt
			}
			if l.StatementGate.BlockAt != nil {
				g.BlockAt = *l.StatementGate.BlockAt
			}
			if l.StatementGate.MaxPending != nil {
				g.MaxPending = *l.StatementGate.MaxPending
			}
			if g.ApproverToken, err = resolve(l.StatementGate.ApproverToken, src+".statementGate.approverToken"); err != nil {
				return "", err
			}
			entry.StatementGate = g
		}
		if l.MaxRequestBytes != nil {
			entry.MaxRequestBytes = *l.MaxRequestBytes
		}
		if l.MaxResponseBytes != nil {
			entry.MaxResponseBytes = *l.MaxResponseBytes
		}
		if l.UpstreamInsecureSkipVerify != nil {
			entry.UpstreamInsecureSkipVerify = *l.UpstreamInsecureSkipVerify
		}
		out = append(out, entry)
	}
	b, _ := json.Marshal(out) // plain strings/numbers/bools: cannot fail
	return string(b), nil
}
