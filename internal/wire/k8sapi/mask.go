package k8sapi

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/curlix-io/curlix/internal/k8smask"
)

const redacted = k8smask.Redacted

// maskSecretFields masks a decoded document with the shared rule set
// (internal/k8smask): Secret/ConfigMap data, sensitive keys, env values and
// credential patterns, recursively at any depth.
func maskSecretFields(payload any) any { return k8smask.MaskValue(payload) }

// maskSecretJSON masks a JSON body (or watch stream of JSON objects).
// Unparseable input is an error, never a raw passthrough: the previous
// fallthrough returned non-JSON/malformed bodies unchanged, which leaked
// exactly the responses masking could not inspect (protobuf, YAML, watch
// streams after the first object).
func maskSecretJSON(raw []byte) ([]byte, error) {
	return k8smask.MaskJSON(raw, "")
}

// forceKindForResource maps the request resource to the kind its response
// must be masked as, even if the body omits or spoofs "kind".
func forceKindForResource(resource string) string {
	switch strings.ToLower(resource) {
	case "secrets":
		return "Secret"
	case "configmaps":
		return "ConfigMap"
	default:
		return ""
	}
}

// maskResponseBody masks one upstream response body for the client, or
// returns an error when the body cannot be inspected. Callers must withhold
// the body on error (fail closed), never forward it raw.
//
//   - Pod log subresource: plain text by design; credential patterns are
//     redacted and the rest of the log is preserved.
//   - Kubernetes API paths (/api, /apis): the gateway forces
//     Accept: application/json upstream (see forwardRequest), so anything
//     that still arrives non-JSON (protobuf, YAML, table, compressed or
//     malformed) is withheld rather than passed through unmasked.
//   - Other paths (healthz, metrics, discovery): JSON is masked
//     structurally, plain text is pattern-redacted.
func maskResponseBody(body []byte, contentType, path string) ([]byte, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return body, nil
	}
	resource, _, subresource := parseResourceNameSubresource(path)
	if subresource == "log" {
		return []byte(k8smask.MaskText(string(body))), nil
	}
	ct := strings.ToLower(contentType)
	isJSON := strings.Contains(ct, "json")
	trimmed := bytes.TrimSpace(body)
	sniffsJSON := len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
	if isAPIPath(path) {
		if !isJSON && !sniffsJSON {
			return nil, fmt.Errorf("kubernetes: non-JSON API response withheld (content-type %q)", contentType)
		}
		return k8smask.MaskJSON(body, forceKindForResource(resource))
	}
	if isJSON || sniffsJSON {
		return k8smask.MaskJSON(body, forceKindForResource(resource))
	}
	return []byte(k8smask.MaskText(string(body))), nil
}

func isAPIPath(path string) bool {
	return strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/apis/") ||
		path == "/api" || path == "/apis"
}
