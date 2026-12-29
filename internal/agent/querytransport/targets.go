package querytransport

import "github.com/curlix-io/curlix/internal/agent/dbquery"

// Target declares a database binding the agent can execute Query assignments for.
type Target = dbquery.Target

// ParseTargets decodes CURLIX_AGENT_GATEWAY_TARGETS JSON.
func ParseTargets(raw string) []Target {
	return dbquery.ParseTargets(raw)
}
