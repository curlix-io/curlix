package fleet

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Precedence is the one stated rule for where config lives, shared
// by code, --validate warnings, --print-effective-config, and docs:
//
//   - OSS standalone: curlix.yaml only. There is no UI and no
//     central config; env/CLI overrides sit above YAML as before.
//   - Paid central policy (mask entities, hold/block thresholds,
//     deny words) is tighten-only over the YAML floor: entities and
//     deny words union, thresholds take the lower set value. Central
//     config can never loosen what YAML set.
//   - Customer endpoints and secret values are YAML-only, never
//     central. The one exception is secret_refs: purpose -> path
//     reference only (ssm:/..., secrets-manager:name#key,
//     vault:path#key, env:NAME, file:/path), resolved by this
//     Sidecar customer-side. A pulled config carrying an endpoint
//     or a secret value is rejected below, so a compromised or
//     misconfigured control plane cannot redirect customer-side
//     calls or plant a credential.
const Precedence = "OSS: YAML only; Paid central policy (mask entities, hold/block thresholds, deny words) tighten-only over YAML; customer endpoints/secret values YAML only, never central; secret_refs paths only, resolved customer-side"

// centralAllowedFields is the complete central policy surface.
// Anything else is either rejected (endpoint/secret-shaped, below)
// or ignored (unknown non-sensitive field, for forward compatibility
// with a newer control plane).
var centralAllowedFields = map[string]bool{
	"version":       true,
	"mask_entities": true,
	"hold_at":       true,
	"block_at":      true,
	"deny_words":    true,
	"secret_refs":   true,
}

// forbiddenCentralField reports whether a central-config field name
// is endpoint- or secret-shaped. Matching is on the normalized name
// (lower-case, separators dropped) so presidio_url, presidioUrl,
// and presidio-url are all caught. The value is never inspected or
// echoed.
func forbiddenCentralField(name string) bool {
	norm := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(name))
	for _, frag := range []string{
		"presidio", "llm", "endpoint", "url", "apikey", "secret",
		"token", "password", "credential", "privatekey", "signing",
		"analyze", "anonymize", "recognizer",
	} {
		if strings.Contains(norm, frag) {
			return true
		}
	}
	return false
}

// UnmarshalJSON decodes a pulled central config, rejecting any
// endpoint or secret field fail-closed (the whole config is
// refused, keeping the last good overlay; see Client.applyConfig).
// Unknown non-sensitive fields are ignored so a newer control plane
// does not break an older Sidecar. Error messages name the field
// only, never its value.
func (c *CentralConfig) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if centralAllowedFields[k] {
			continue
		}
		if forbiddenCentralField(k) {
			return fmt.Errorf("fleet config: field %q is not allowed in central config: customer endpoints and secrets are YAML-only and are never pulled from central config", k)
		}
	}
	type plain CentralConfig
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*c = CentralConfig(p)
	return nil
}

// SetAppliedCentral installs a validated effective config together
// with the central config it was merged from, so
// --print-effective-config can show local vs central vs merged.
func SetAppliedCentral(eff Effective, central CentralConfig) {
	cp := central
	applied.Store(&appliedState{effective: eff, version: central.Version, central: &cp})
}

// CurrentCentral returns the last applied central config, if any.
func CurrentCentral() (CentralConfig, bool) {
	s := applied.Load()
	if s == nil || s.central == nil {
		return CentralConfig{}, false
	}
	return *s.central, true
}
