package fleet

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Precedence is the one stated rule for where config lives, shared
// by code, --validate warnings, --print-effective-config, and docs:
//
//   - OSS standalone: curlix.yaml only. There is no UI and no
//     central config; env/CLI overrides sit above YAML as before.
//   - Paid central policy (mask entities/mode, column/field/detection
//     rules, recognizers, bundles, thresholds, deny words) is
//     tighten-only over the YAML floor: masking only grows, hold/block
//     take the lower set value, strict wins. Central config can never
//     loosen what YAML set, and central ignored/allow-list entries
//     only suppress central-added masking, never the local floor.
//   - Customer endpoints and secret values are YAML-only, never
//     central. The one exception is secret_refs: purpose -> store
//     path reference only, resolved customer-side. A pulled config
//     carrying an endpoint or a secret value is rejected below, so a
//     compromised or misconfigured control plane cannot redirect
//     customer-side calls or plant a credential.
const Precedence = "OSS: YAML only; Paid central masking/policy tighten-only over YAML (strict wins, entities/rules union, thresholds lower); customer endpoints/secret values YAML only, never central; secret_refs paths only, resolved customer-side"

// centralAllowedFields is the complete central policy surface.
// Anything else is either rejected (endpoint/secret-shaped, below)
// or ignored (unknown non-sensitive field, for forward compatibility
// with a newer control plane). Distribution fields (sidecar_ids,
// sidecar_overrides) are removed server-side before serving; if one
// arrives anyway it is ignored like any unknown field.
var centralAllowedFields = map[string]bool{
	"version": true, "mask_entities": true, "mask_mode": true,
	"hold_at": true, "block_at": true, "deny_words": true,
	"name": true, "description": true, "resource_overrides": true,
	"default_score_threshold": true, "language": true,
	"ignored_entities": true, "allow_list": true, "ner_enabled": true,
	"column_rules": true, "column_rule_scopes": true,
	"field_rules": true, "detection_rules": true, "recognizers": true,
	"entity_bundles": true, "attribute_ids": true, "secret_refs": true,
}

// forbiddenFragments are endpoint/secret-shaped key fragments,
// rejected at any depth. Recognizer definitions are policy and are
// allowed; the endpoint that runs them is YAML-only and its keys
// still reject here.
var forbiddenFragments = []string{
	"endpoint", "url", "uri", "host", "secret", "token", "password",
	"api_key", "apikey", "credential", "presidio", "llm", "model",
	"analyze", "anonymize", "privatekey", "private_key", "signing", "recognizers_file", "recognizer_file",
}

func forbiddenCentralField(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	norm := strings.NewReplacer("_", "", "-", "", ".", "").Replace(lower)
	for _, frag := range forbiddenFragments {
		if strings.Contains(lower, frag) || strings.Contains(norm, strings.ReplaceAll(frag, "_", "")) {
			return true
		}
	}
	return false
}

// isDataNameMap reports whether this mapping's keys are data names
// (columns/categories/resources being masked), not config fields:
// field_rules pii_fields/discovered_fields keys like payment_token,
// partial_redaction_config category names, and user-named resource /
// scope labels. Their keys skip the fragment check; values under
// them are still scanned, so a nested endpoint/secret config key
// rejects as before. Mirrors the control plane's exceptions.
func isDataNameMap(segments []string) bool {
	join := strings.Join(segments, "/")
	switch join {
	case "field_rules/[]/pii_fields", "field_rules/[]/discovered_fields",
		"resource_overrides", "sidecar_overrides", "column_rule_scopes":
		return true
	}
	if len(segments) == 3 && segments[0] == "sidecar_overrides" && segments[2] == "resource_overrides" {
		return true
	}
	if len(segments) == 3 && segments[0] == "column_rules" && segments[2] == "partial_redaction_config" {
		return true
	}
	if len(segments) == 4 && segments[0] == "column_rule_scopes" && segments[3] == "partial_redaction_config" {
		return true
	}
	return false
}

// rejectForbidden scans decoded JSON recursively. The exact top-level
// secret_refs mapping is the sole exception (its reference grammar is
// enforced in ValidateCentral); nested or case-variant secret_refs
// still rejects. Depth/node caps fail closed on pathological input.
func rejectForbidden(value any, segments []string, path string, budget *int) error {
	*budget--
	if *budget < 0 || len(segments) > 16 {
		return fmt.Errorf("fleet config: central config is too large or nested too deeply")
	}
	switch v := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		dataNames := isDataNameMap(segments)
		for _, k := range keys {
			if len(segments) == 0 && k == "secret_refs" {
				continue
			}
			if !dataNames && forbiddenCentralField(k) {
				return fmt.Errorf("fleet config: field %q is not allowed in central config: customer endpoints and secret values are YAML-only and are never pulled from central config", path+k)
			}
			if err := rejectForbidden(v[k], append(append([]string(nil), segments...), k), path+k+".", budget); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := rejectForbidden(item, append(append([]string(nil), segments...), "[]"), path, budget); err != nil {
				return err
			}
		}
	}
	return nil
}

// UnmarshalJSON decodes a pulled central config, rejecting any
// endpoint or secret field at any depth fail-closed (the whole
// config is refused, keeping the last good overlay; see
// Client.applyConfig). Version accepts a JSON number or string (the
// control plane serves an integer); hold_at/block_at accept integral
// numbers. Unknown non-sensitive fields are ignored so a newer
// control plane does not break an older binary. Error messages name
// the field only, never its value.
func (c *CentralConfig) UnmarshalJSON(data []byte) error {
	var generic any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return err
	}
	budget := 20000
	if err := rejectForbidden(generic, nil, "", &budget); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	// Normalize version (int or string) and integral thresholds.
	if v, ok := raw["version"]; ok {
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			var n json.Number
			d := json.NewDecoder(bytes.NewReader(v))
			d.UseNumber()
			if err := d.Decode(&n); err != nil {
				return fmt.Errorf("fleet config: version must be a string or integer")
			}
			if _, err := n.Int64(); err != nil {
				return fmt.Errorf("fleet config: version must be a string or integer")
			}
			raw["version"] = json.RawMessage(strconv.Quote(n.String()))
		}
	}
	for _, field := range []string{"hold_at", "block_at"} {
		v, ok := raw[field]
		if !ok {
			continue
		}
		var f float64
		if err := json.Unmarshal(v, &f); err != nil {
			return fmt.Errorf("fleet config: %s must be a number", field)
		}
		if f != float64(int64(f)) {
			return fmt.Errorf("fleet config: %s must be a whole number", field)
		}
		raw[field] = json.RawMessage(strconv.FormatInt(int64(f), 10))
	}
	// raw came from a successful unmarshal (plus integer rewrites), so
	// re-marshaling it cannot fail.
	normalized, _ := json.Marshal(raw)
	type plain CentralConfig
	var p plain
	if err := json.Unmarshal(normalized, &p); err != nil {
		return err
	}
	*c = CentralConfig(p)
	return nil
}

// SetAppliedCentral installs a validated effective config together
// with the central config it was merged from and its compiled
// enforcement view, so masking and --print-effective-config see the
// same overlay. A compile failure installs no compiled view; maskers
// then fail closed under central strict (see internal/mask).
func SetAppliedCentral(eff Effective, central CentralConfig) {
	cp := central
	compiled, _ := CompileCentral(central)
	applied.Store(&appliedState{effective: eff, version: central.Version, central: &cp, compiled: compiled})
}

// CurrentCentral returns the last applied central config, if any.
func CurrentCentral() (CentralConfig, bool) {
	s := applied.Load()
	if s == nil || s.central == nil {
		return CentralConfig{}, false
	}
	return *s.central, true
}
