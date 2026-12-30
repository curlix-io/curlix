package config

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/curlix-io/curlix/internal/fleet"
	"gopkg.in/yaml.v3"
)

// One-place config: see fleet.Precedence for the stated rule. This
// file renders it: --print-effective-config shows local YAML vs
// central (fleet-pulled) vs merged per field with its source, and
// --validate warns when YAML masking/policy sits under a
// control_plane block. Secrets are shown as {env:}/{file:}
// references only; inline secret values and URL credentials are
// never printed. The YAML is read generically (no second schema):
// unknown fields are --validate's job, not the printer's.

// onePlaceWarning is the --validate warning for YAML masking/policy
// combined with a control_plane block. Empty means no warning.
func onePlaceWarning(cfg nestedConfig) string {
	if cfg.ControlPlaneFleet == nil {
		return ""
	}
	local := cfg.Mask != nil || cfg.Policy != nil ||
		cfg.Masking.Mode != "" || len(cfg.Masking.Entities) > 0 ||
		cfg.Masking.AnalyzeURL != "" || cfg.Masking.AnonymizeURL != "" ||
		cfg.Agent.StatementGate != nil
	if !local {
		for _, l := range cfg.Listeners {
			if len(l.DenyWords) > 0 {
				local = true
				break
			}
		}
	}
	if !local {
		return ""
	}
	return "masking/policy is set in YAML and control_plane is set: YAML is the local floor and central policy can only tighten it, never loosen it; customer endpoints/secrets (Presidio/LLM URLs, key refs) stay in YAML only — see `curlix sidecar --config <file> --print-effective-config` for local vs central vs merged"
}

type localEffective struct {
	floor             fleet.LocalFloor
	mode              string
	presidioAnalyze   string
	presidioAnonymize string
	language          string
	llmEndpoint       string
	llmModel          string
	controlPlaneURL   string
	configPull        string
	hasControlPlane   bool
	hasLocalPolicy    bool
	secretRefs        []string
}

func yamlChild(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func yamlScalar(node *yaml.Node) string {
	if node == nil || node.Kind != yaml.ScalarNode {
		return ""
	}
	return strings.TrimSpace(node.Value)
}

func yamlStrings(node *yaml.Node) []string {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.ScalarNode {
		if v := yamlScalar(node); v != "" {
			return []string{v}
		}
		return nil
	}
	var out []string
	for _, item := range node.Content {
		if v := yamlScalar(item); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func yamlInt(node *yaml.Node) int {
	n, _ := strconv.Atoi(yamlScalar(node))
	return n
}

// sanitizeEndpoint strips URL credentials, query, and fragment so an
// endpoint can be shown without leaking anything embedded in it.
func sanitizeEndpoint(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
		return u.Scheme + "://" + u.Host + u.Path
	}
	if strings.ContainsAny(raw, "@?#") {
		return "<redacted endpoint>"
	}
	return raw
}

func secretKeyName(key string) bool {
	norm := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(key))
	if norm == "key" {
		return true
	}
	for _, frag := range []string{"token", "password", "secret", "apikey", "privatekey", "credential"} {
		if strings.Contains(norm, frag) {
			return true
		}
	}
	return false
}

// scanSecretRefs walks the YAML collecting secret references
// ({env: NAME} / {file: /path} / {ssm: /path} / {secretsManager: name#key} / {vault: path#key}) and redacting inline secret values.
// Values are never recorded.
func scanSecretRefs(path string, node *yaml.Node, out *[]string) {
	if node == nil {
		return
	}
	switch node.Kind {
	case yaml.MappingNode:
		if path != "" && len(node.Content) == 2 {
			k := node.Content[0].Value
			if (k == "env" || k == "file" || k == "ssm" || k == "secretsManager" || k == "secrets_manager" || k == "vault") && node.Content[1].Kind == yaml.ScalarNode {
				*out = append(*out, fmt.Sprintf("%s = {%s: %s}", path, k, yamlScalar(node.Content[1])))
				return
			}
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := node.Content[i].Value
			v := node.Content[i+1]
			child := k
			if path != "" {
				child = path + "." + k
			}
			if secretKeyName(k) && v.Kind == yaml.ScalarNode && yamlScalar(v) != "" {
				*out = append(*out, child+" = <redacted: inline secret value not shown>")
				continue
			}
			scanSecretRefs(child, v, out)
		}
	case yaml.SequenceNode:
		for i, item := range node.Content {
			scanSecretRefs(fmt.Sprintf("%s[%d]", path, i), item, out)
		}
	}
}

func parseLocalEffective(raw []byte) (localEffective, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return localEffective{}, fmt.Errorf("parse config YAML: %w", err)
	}
	var root *yaml.Node
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		root = doc.Content[0]
	}
	var local localEffective
	if root == nil || root.Kind != yaml.MappingNode {
		return local, nil
	}
	mask := yamlChild(root, "mask")
	masking := yamlChild(root, "masking")
	policy := yamlChild(root, "policy")

	local.floor.MaskEntities = append(local.floor.MaskEntities, yamlStrings(yamlChild(mask, "entities"))...)
	if rules := yamlChild(mask, "rules"); rules != nil {
		for _, rule := range rules.Content {
			if e := yamlScalar(yamlChild(rule, "entity")); e != "" {
				local.floor.MaskEntities = append(local.floor.MaskEntities, e)
			}
			local.floor.MaskEntities = append(local.floor.MaskEntities, yamlStrings(yamlChild(rule, "entities"))...)
		}
	}
	local.floor.MaskEntities = append(local.floor.MaskEntities, yamlStrings(yamlChild(masking, "entities"))...)
	local.mode = yamlScalar(yamlChild(mask, "mode"))
	if local.mode == "" {
		local.mode = yamlScalar(yamlChild(masking, "mode"))
	}
	if yamlScalar(yamlChild(mask, "enabled")) == "false" {
		local.mode = ModeOff
	}
	local.presidioAnalyze = sanitizeEndpoint(firstScalar(masking, "analyzeUrl", "analyze_url"))
	local.presidioAnonymize = sanitizeEndpoint(firstScalar(masking, "anonymizeUrl", "anonymize_url"))
	local.language = yamlScalar(yamlChild(masking, "language"))
	llm := yamlChild(masking, "llm")
	local.llmEndpoint = sanitizeEndpoint(yamlScalar(yamlChild(llm, "endpoint")))
	local.llmModel = yamlScalar(yamlChild(llm, "model"))

	local.floor.HoldAt = yamlInt(yamlChild(policy, "hold_at"))
	local.floor.BlockAt = yamlInt(yamlChild(policy, "block_at"))
	if local.floor.HoldAt == 0 && local.floor.BlockAt == 0 {
		gate := yamlChild(yamlChild(root, "agent"), "statementGate")
		local.floor.HoldAt = yamlInt(yamlChild(gate, "holdAt"))
		local.floor.BlockAt = yamlInt(yamlChild(gate, "blockAt"))
	}
	if listeners := yamlChild(root, "listeners"); listeners != nil {
		for _, l := range listeners.Content {
			local.floor.DenyWords = append(local.floor.DenyWords, yamlStrings(yamlChild(l, "deny_words"))...)
		}
	}
	if httpListeners := yamlChild(yamlChild(root, "agent"), "httpListeners"); httpListeners != nil {
		for _, l := range httpListeners.Content {
			if callers := yamlChild(l, "callers"); callers != nil {
				for _, c := range callers.Content {
					rules := yamlChild(c, "safetyRules")
					local.floor.DenyWords = append(local.floor.DenyWords, yamlStrings(yamlChild(rules, "denyWords"))...)
				}
			}
		}
	}
	if cp := yamlChild(root, "control_plane"); cp != nil {
		local.hasControlPlane = true
		local.controlPlaneURL = sanitizeEndpoint(yamlScalar(yamlChild(cp, "url")))
		local.configPull = yamlScalar(yamlChild(cp, "config_pull"))
	}
	local.hasLocalPolicy = mask != nil || policy != nil || masking != nil ||
		len(local.floor.DenyWords) > 0
	scanSecretRefs("", root, &local.secretRefs)
	sort.Strings(local.secretRefs)
	return local, nil
}

func firstScalar(node *yaml.Node, keys ...string) string {
	for _, k := range keys {
		if v := yamlScalar(yamlChild(node, k)); v != "" {
			return v
		}
	}
	return ""
}

func showList(values []string) string {
	if len(values) == 0 {
		return "(unset)"
	}
	return "[" + strings.Join(values, ", ") + "]"
}

func showInt(v int) string {
	if v == 0 {
		return "(unset)"
	}
	return strconv.Itoa(v)
}

func showValue(v string) string {
	if v == "" {
		return "(unset)"
	}
	return v
}

func mergedSource(localSet, centralSet bool, how string) string {
	switch {
	case localSet && centralSet:
		return "yaml+central (" + how + ")"
	case localSet:
		return "yaml"
	case centralSet:
		return "central"
	default:
		return "unset"
	}
}

// showCentralRules summarizes extended central sections by count
// only (no values, no secret paths).
func showCentralRules(c fleet.CentralConfig) string {
	return fmt.Sprintf("detection_rules=%d recognizers=%d bundles=%d field_rules=%d resource_overrides=%d attribute_ids=%d",
		len(c.DetectionRules), len(c.Recognizers), len(c.EntityBundles), len(c.FieldRules), len(c.ResourceOverrides), len(c.AttributeIDs))
}

func showSecretRefPurposes(c fleet.CentralConfig) string {
	if len(c.SecretRefs) == 0 {
		return "(none)"
	}
	purposes := make([]string, 0, len(c.SecretRefs))
	for purpose := range c.SecretRefs {
		purposes = append(purposes, purpose)
	}
	sort.Strings(purposes)
	return strings.Join(purposes, ",") + " (paths only)"
}

// EffectiveConfigReport renders local YAML vs central vs merged,
// per field with source. central=nil means none was pulled in this
// process (offline print): merged is the local YAML floor. A
// supplied central config is validated first and refused whole if
// invalid. Secret values never appear; references only.
func EffectiveConfigReport(raw []byte, central *fleet.CentralConfig) (string, error) {
	local, err := parseLocalEffective(raw)
	if err != nil {
		return "", err
	}
	var merged fleet.Effective
	centralNote := "none pulled in this process (offline print; merged = local YAML floor)"
	var c fleet.CentralConfig
	if central != nil {
		if err := fleet.ValidateCentral(*central); err != nil {
			return "", err
		}
		c = *central
		merged = fleet.MergeTightenOnly(local.floor, c)
		centralNote = "version " + c.Version
	} else {
		merged = fleet.MergeTightenOnly(local.floor, fleet.CentralConfig{Version: "none"})
	}
	centralCell := func(v string) string {
		if central == nil {
			return "(not pulled)"
		}
		return v
	}

	var b strings.Builder
	b.WriteString("# curlix effective configuration (secrets redacted; refs only)\n")
	b.WriteString("# precedence: " + fleet.Precedence + "\n")
	b.WriteString("# central: " + centralNote + "\n")
	row := func(field, localV, centralV, mergedV, source string) {
		fmt.Fprintf(&b, "%s | local YAML: %s | central: %s | merged: %s | source: %s\n",
			field, localV, centralV, mergedV, source)
	}
	row("mask.entities", showList(local.floor.MaskEntities),
		centralCell(showList(c.MaskEntities)), showList(merged.MaskEntities),
		mergedSource(len(local.floor.MaskEntities) > 0, central != nil && len(c.MaskEntities) > 0, "tighten-only union"))
	mergedMode := local.mode
	if merged.MaskMode == "strict" {
		mergedMode = "strict"
	}
	row("mask.mode", showValue(local.mode), centralCell(showValue(c.MaskMode)), showValue(mergedMode), mergedSource(local.mode != "", central != nil && c.MaskMode != "", "strict wins; central turns masking on over off"))
	if central != nil {
		row("mask.central_rules", "-", showCentralRules(c), showCentralRules(c), "central (tighten-only)")
		row("secret_refs", "-", showSecretRefPurposes(c), showSecretRefPurposes(c), "central paths only, resolved customer-side")
	}
	row("policy.hold_at", showInt(local.floor.HoldAt),
		centralCell(showInt(c.HoldAt)), showInt(merged.HoldAt),
		mergedSource(local.floor.HoldAt > 0, central != nil && c.HoldAt > 0, "tighten-only, lower wins"))
	row("policy.block_at", showInt(local.floor.BlockAt),
		centralCell(showInt(c.BlockAt)), showInt(merged.BlockAt),
		mergedSource(local.floor.BlockAt > 0, central != nil && c.BlockAt > 0, "tighten-only, lower wins"))
	row("deny_words", showList(local.floor.DenyWords),
		centralCell(showList(c.DenyWords)), showList(merged.DenyWords),
		mergedSource(len(local.floor.DenyWords) > 0, central != nil && len(c.DenyWords) > 0, "tighten-only union"))
	row("presidio.analyze_url", showValue(local.presidioAnalyze), "- (yaml only)", showValue(local.presidioAnalyze), "yaml only")
	row("presidio.anonymize_url", showValue(local.presidioAnonymize), "- (yaml only)", showValue(local.presidioAnonymize), "yaml only")
	row("presidio.language", showValue(local.language), "- (yaml only)", showValue(local.language), "yaml only")
	row("llm.endpoint", showValue(local.llmEndpoint), "- (yaml only)", showValue(local.llmEndpoint), "yaml only")
	row("llm.model", showValue(local.llmModel), "- (yaml only)", showValue(local.llmModel), "yaml only")
	row("control_plane.url", showValue(local.controlPlaneURL), "- (yaml only)", showValue(local.controlPlaneURL), "yaml only")
	row("control_plane.config_pull", showValue(local.configPull), "- (yaml only)", showValue(local.configPull), "yaml only")

	b.WriteString("secret refs (values never shown):\n")
	if len(local.secretRefs) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, ref := range local.secretRefs {
		b.WriteString("  " + ref + "\n")
	}
	if local.hasControlPlane && local.hasLocalPolicy {
		b.WriteString("# warning: masking/policy is set in YAML and control_plane is set: YAML is the local floor and central policy can only tighten it, never loosen it\n")
	}
	b.WriteString("# note: deny_words merged is the union of local listener rules and the central statement-gate list; central policy tightens over mask.mode off (masking turns on for central-added rules) and central ignored/allow-list never suppress the YAML floor\n")
	return b.String(), nil
}
