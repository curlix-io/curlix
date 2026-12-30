package config

import (
	"encoding/json"
	"fmt"

	"github.com/curlix-io/curlix/internal/adminaudit"
)

// AdminAuditEnvKey carries the resolved admin:/audit: blocks as
// JSON. It contains the admin token, so it is treated as secret
// everywhere (redacted in `config print`, inline-secret warnings).
const AdminAuditEnvKey = "CURLIX_AGENT_ADMIN_AUDIT"

// adminYAML is the simple-schema admin block: a read-only local
// health/stats/config/events/metrics surface. Absent = off. When
// present without listen, it binds loopback only; a non-loopback
// listen requires token as an {env:}/{file:} reference.
type adminYAML struct {
	Listen string     `yaml:"listen"`
	Token  *secretRef `yaml:"token"`
}

// auditYAML is the simple-schema audit block. Absent = audit
// records to stdout with existing behavior. redact_statements
// defaults true and fail_open defaults false (fail closed) when
// the block is present.
type auditYAML struct {
	File              string `yaml:"file"`
	RedactStatements  *bool  `yaml:"redact_statements"`
	MaxStatementBytes *int   `yaml:"max_statement_bytes"`
	AsyncQueueSize    *int   `yaml:"async_queue_size"`
	MemoryBuffer      *int   `yaml:"memory_buffer"`
	FailOpen          *bool  `yaml:"fail_open"`
}

// marshalAdminAudit validates admin:/audit: and encodes them for
// AdminAuditEnvKey. Validation is shared with the runtime parser
// (internal/adminaudit) so YAML and env forms cannot drift.
// Explicit audit.fail_open: true produces an operator warning.
func marshalAdminAudit(cfg nestedConfig) (string, []string, error) {
	out := adminaudit.Config{
		AdminEnabled: cfg.Admin != nil,
		AuditEnabled: cfg.Audit != nil,
	}
	if cfg.Admin != nil {
		out.AdminListen = cfg.Admin.Listen
		if cfg.Admin.Token != nil {
			token, err := cfg.Admin.Token.resolve()
			if err != nil {
				return "", nil, fmt.Errorf("admin.token: %w", err)
			}
			out.AdminToken = token
		}
	}
	if cfg.Audit != nil {
		out.AuditFile = cfg.Audit.File
		out.RedactStatements = cfg.Audit.RedactStatements
		if cfg.Audit.MaxStatementBytes != nil {
			out.MaxStatementBytes = *cfg.Audit.MaxStatementBytes
		}
		if cfg.Audit.AsyncQueueSize != nil {
			out.AsyncQueueSize = *cfg.Audit.AsyncQueueSize
		}
		if cfg.Audit.MemoryBuffer != nil {
			out.MemoryBuffer = *cfg.Audit.MemoryBuffer
		}
		if cfg.Audit.FailOpen != nil {
			out.FailOpen = *cfg.Audit.FailOpen
		}
	}
	b, _ := json.Marshal(out) // plain strings/numbers/bools: cannot fail
	if _, err := adminaudit.ParseConfig(string(b)); err != nil {
		return "", nil, err
	}
	var warnings []string
	if out.FailOpen {
		warnings = append(warnings,
			"audit.fail_open is true: audit write failures will drop records instead of blocking; the process can run unaudited")
	}
	if cfg.Audit != nil && cfg.Audit.RedactStatements != nil && !*cfg.Audit.RedactStatements {
		warnings = append(warnings,
			"audit.redact_statements is false: statement text will be written to the audit destination (truncated to audit.max_statement_bytes)")
	}
	return string(b), warnings, nil
}
