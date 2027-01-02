// Package k8smask is the single Kubernetes masking rule set shared by the
// kubectl API gateway (internal/wire/k8sapi) and the agent kubectl tool
// (internal/agent/k8sexec). One implementation for both paths, so a
// format or field masked on one path (YAML, env, logs) cannot leak on the
// other.
//
// Rules, applied recursively at any nesting depth (not only List.items):
//   - Secret data/stringData: every value redacted.
//   - ConfigMap binaryData: every value redacted; data values redacted when
//     the key looks sensitive, otherwise credential patterns inside the
//     (often embedded-config) value are redacted in place.
//   - Sensitive keys anywhere (password/token/api-key/credentials/...):
//     value redacted. Reference keys (secretName, secretKeyRef, ...) name a
//     secret rather than carrying one and are preserved.
//   - Pod/container env entries whose name looks sensitive: value redacted.
//   - Every remaining string, and all plain text (pod logs, describe/table
//     output, stderr): credential patterns redacted (Bearer/Basic auth, JWT,
//     PEM private keys, AWS access keys, URL userinfo, sensitive
//     key=value / key: value assignments).
//   - The kubectl last-applied-configuration annotation embeds a whole
//     manifest as a JSON string; it is parsed and masked structurally.
//
// Masking is fail-closed at the call sites: a body that should be structured
// but cannot be parsed is withheld, never forwarded raw (see MaskJSON).
package k8smask

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Redacted replaces every masked value.
const Redacted = "[MASKED]"

// marshalJSON is a seam so tests can exercise MaskJSON's re-encoding-error
// path, which a payload decoded from JSON cannot otherwise trigger.
var marshalJSON = json.Marshal

// MaskValue masks a decoded JSON/YAML document (map[string]any / []any /
// scalars, as encoding/json and gopkg.in/yaml.v3 produce).
func MaskValue(v any) any { return maskValue(v, "") }

// MaskValueAs is MaskValue with a forced top-level kind, for when the caller
// knows the resource from the request (e.g. GET .../secrets/{name}) even if
// the body omits or spoofs "kind". List items inherit the forced kind.
func MaskValueAs(v any, forceKind string) any { return maskValue(v, forceKind) }

func maskValue(v any, forceKind string) any {
	switch t := v.(type) {
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = maskValue(item, forceKind)
		}
		return out
	case map[string]any:
		kind, _ := t["kind"].(string)
		if kind == "" {
			kind = forceKind
		}
		out := make(map[string]any, len(t))
		for k, val := range t {
			if k == "items" {
				// List items inherit the item kind: SecretList items are
				// Secrets even when each item omits "kind".
				itemKind := forceKind
				if itemKind == "" && strings.HasSuffix(kind, "List") {
					itemKind = strings.TrimSuffix(kind, "List")
				}
				out[k] = maskValue(val, itemKind)
				continue
			}
			out[k] = maskField(kind, k, val)
		}
		return out
	case string:
		return MaskText(t)
	default:
		return v
	}
}

func maskField(kind, key string, val any) any {
	switch {
	case strings.EqualFold(kind, "Secret") && (key == "data" || key == "stringData"):
		return redactAny(val)
	case strings.EqualFold(kind, "ConfigMap") && key == "binaryData":
		return redactAny(val)
	case strings.EqualFold(kind, "ConfigMap") && key == "data":
		if m, ok := val.(map[string]any); ok {
			out := make(map[string]any, len(m))
			for k, entry := range m {
				if IsSensitiveKey(k) {
					out[k] = redactAny(entry)
				} else {
					out[k] = maskValue(entry, "")
				}
			}
			return out
		}
		return redactAny(val)
	case key == "env":
		return maskEnv(val)
	case key == "kubectl.kubernetes.io/last-applied-configuration":
		if s, ok := val.(string); ok {
			if masked, err := MaskJSON([]byte(s), ""); err == nil {
				return string(masked)
			}
			return MaskText(s)
		}
		return maskValue(val, "")
	case IsSensitiveKey(key) && !isReferenceKey(key):
		return redactAny(val)
	default:
		// items and every other nested structure recurse fully; a Secret
		// nested anywhere (not only under a List) is still masked.
		return maskValue(val, "")
	}
}

// maskEnv redacts env[].value when the variable name looks sensitive.
// valueFrom references (secretKeyRef/configMapKeyRef/fieldRef) carry no
// value and pass through the generic rules.
func maskEnv(val any) any {
	list, ok := val.([]any)
	if !ok {
		return maskValue(val, "")
	}
	out := make([]any, len(list))
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			out[i] = maskValue(item, "")
			continue
		}
		name, _ := m["name"].(string)
		entry := make(map[string]any, len(m))
		for k, v := range m {
			if k == "value" && IsSensitiveKey(name) {
				entry[k] = redactAny(v)
			} else {
				entry[k] = maskValue(v, "")
			}
		}
		out[i] = entry
	}
	return out
}

// redactAny redacts every leaf, preserving map keys / list shape so the
// client still sees which entries exist.
func redactAny(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, entry := range t {
			out[k] = redactAny(entry)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = redactAny(item)
		}
		return out
	case nil:
		return nil
	case string:
		if t == "" {
			return t
		}
		return Redacted
	default:
		return Redacted
	}
}

var sensitiveSubstrings = []string{
	"password", "passwd", "passphrase", "secret", "token", "apikey",
	"accesskey", "privatekey", "clientsecret", "credential",
	"authorization", "sessionkey", "encryptionkey", "signingkey",
	"bearer", "cookie", "connectionstring", "dsn",
}

// IsSensitiveKey reports whether a field or env-var name looks like it
// carries a credential. Matching is on the name with -, _ and . removed,
// so api-key, API_KEY and apiKey all match.
func IsSensitiveKey(name string) bool {
	n := normalizeKey(name)
	if n == "pwd" || n == "auth" || n == "tlskey" {
		return true
	}
	for _, s := range sensitiveSubstrings {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

// isReferenceKey names a secret/config rather than carrying its value
// (secretName, secretKeyRef, imagePullSecrets, ...). Redacting these would
// hide routing metadata without protecting any credential.
func isReferenceKey(name string) bool {
	n := normalizeKey(name)
	switch n {
	case "secretname", "secretkeyref", "configmapkeyref", "configmapname",
		"imagepullsecrets", "secrets", "secretref", "secretrefs",
		"tokenreview", "serviceaccounttokenname":
		return true
	}
	return strings.HasSuffix(n, "secretname") || strings.HasSuffix(n, "secretkeyref")
}

func normalizeKey(name string) string {
	r := strings.NewReplacer("-", "", "_", "", ".", "", " ", "")
	return strings.ToLower(r.Replace(name))
}

// MaskJSON masks one JSON document, or a stream of them (a watch response is
// newline-delimited JSON objects; decoding only the first and passing the
// rest through was a leak). Any unparseable content is an error: callers
// must withhold the body rather than forward it raw.
func MaskJSON(raw []byte, forceKind string) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var out bytes.Buffer
	for {
		var payload any
		err := dec.Decode(&payload)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("k8smask: unparseable JSON body withheld: %w", err)
		}
		masked, err := marshalJSON(MaskValueAs(payload, forceKind))
		if err != nil {
			return nil, fmt.Errorf("k8smask: re-encoding masked body: %w", err)
		}
		if out.Len() > 0 {
			out.WriteByte('\n')
		}
		out.Write(masked)
	}
	return out.Bytes(), nil
}

var (
	pemPrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	authHeader    = regexp.MustCompile(`(?i)\b(Authorization\s*[:=]\s*)?(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	jwtPattern    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	awsAccessKey  = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	urlUserinfo   = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`)
	emailPattern  = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	ssnPattern    = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	// password=x, "api_key": "x", DB_PASSWORD: x, token = 'x',
	// env[API_KEY]=x. Name list kept at least as broad as IsSensitiveKey
	// plus the connection-string names Curlix masks, so a credential
	// masked structurally does not leak in a log/describe line. Already-
	// redacted markers are consumed whole (no stray "]" on a second pass).
	// Old-format typed labels from an earlier pass, normalized whole.
	oldTypedLabel = regexp.MustCompile(`\[REDACTED(?::[^\]]*)?\]`)
	assignment    = regexp.MustCompile(`(?i)(["']?[A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd|secret|credential|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|token|authorization|auth[_-]?key|cookie|session[_-]?key|encryption[_-]?key|signing[_-]?key|cert[_-]?key|signature|dsn|database[_-]?url|connection[_-]?string|bearer)[A-Za-z0-9_.-]*["']?\]?\s*[:=]\s*)("[^"]*"|'[^']*'|\*\*\*redacted\*\*\*|\[redacted\]|\[REDACTED[^\]]*\]|\[[A-Z][A-Z0-9_]*\]|<redacted>|[^\s,;\]}]+)`)
	// Bare key=/pass=/auth= as whole names (not monkey=/author=).
	bareAssignment = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_.-])(["']?(?:key|pass|auth)["']?\]?\s*[:=]\s*)("[^"]*"|'[^']*'|\*\*\*redacted\*\*\*|\[redacted\]|\[REDACTED[^\]]*\]|\[[A-Z][A-Z0-9_]*\]|<redacted>|[^\s,;\]}]+)`)
	// password is hunter2 / api_key dummy-... (log prose, space form).
	// The value must look credential-shaped (see maskProse) so ordinary
	// text like "password policy" survives.
	proseSecret = regexp.MustCompile(`(?i)\b(password|passwd|passphrase|pwd|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|secret[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|session[_-]?key|auth[_-]?key)(\s+is)?\s+(["']?[^\s,;\]}]+)`)
)

var proseValueStoplist = map[string]bool{
	"policy": true, "name": true, "key": true, "ref": true, "count": true,
	"required": true, "expired": true, "authentication": true, "auth": true,
	"rotation": true, "reset": true, "change": true, "management": true,
	"manager": true, "store": true, "file": true, "field": true,
	"value": true, "values": true, "type": true, "length": true,
	"hash": true, "check": true, "validation": true, "expiry": true,
	"age": true, "history": true,
}

func maskProse(s string) string {
	return proseSecret.ReplaceAllStringFunc(s, func(m string) string {
		parts := proseSecret.FindStringSubmatch(m)
		name, isWord, value := parts[1], parts[2], parts[3]
		bare := strings.Trim(strings.Trim(value, `"'`), ".:)")
		if proseValueStoplist[strings.ToLower(bare)] {
			return m
		}
		credentialShaped := len(bare) >= 8 &&
			(strings.ContainsAny(bare, "0123456789") || strings.ContainsAny(bare, "-_./+="))
		if isWord != "" || strings.HasPrefix(value, `"`) || strings.HasPrefix(value, "'") || credentialShaped {
			return name + isWord + " " + Redacted
		}
		return m
	})
}

// MaskText redacts credential patterns in plain text: pod logs, describe /
// table output, stderr, embedded config files. Ordinary text is preserved.
func MaskText(s string) string {
	if s == "" {
		return s
	}
	// Normalize markers from an earlier masking pass so they are
	// consumed whole instead of leaving bracket fragments behind.
	s = strings.ReplaceAll(s, "[redacted]", Redacted)
	s = strings.ReplaceAll(s, "<redacted>", Redacted)
	s = strings.ReplaceAll(s, "***redacted***", Redacted)
	s = oldTypedLabel.ReplaceAllString(s, Redacted)
	s = pemPrivateKey.ReplaceAllString(s, Redacted)
	s = authHeader.ReplaceAllStringFunc(s, func(m string) string {
		parts := authHeader.FindStringSubmatch(m)
		if parts[1] != "" {
			return parts[1] + Redacted
		}
		return parts[2] + " " + Redacted
	})
	s = jwtPattern.ReplaceAllString(s, Redacted)
	s = awsAccessKey.ReplaceAllString(s, Redacted)
	s = urlUserinfo.ReplaceAllString(s, "${1}"+Redacted+"@")
	s = assignment.ReplaceAllStringFunc(s, func(m string) string {
		parts := assignment.FindStringSubmatch(m)
		name := strings.Trim(parts[1], " \"'")
		name = strings.TrimRight(name, ":=] \"'")
		if isReferenceKey(name) {
			return m
		}
		return parts[1] + Redacted
	})
	s = bareAssignment.ReplaceAllString(s, "${1}${2}"+Redacted)
	s = maskProse(s)
	s = emailPattern.ReplaceAllString(s, "[email]")
	s = ssnPattern.ReplaceAllString(s, "[ssn]")
	return s
}
