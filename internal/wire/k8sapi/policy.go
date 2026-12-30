// Package k8sapi implements the Kubernetes API server's HTTPS/REST surface as a masking proxy
// engine, mirroring the shape of internal/wire/postgres|mysql|mongo (client connects to the agent;
// the agent dials the real upstream — here, the cluster API server — and masks server->client
// payloads before they leave the customer network). Structurally different from those engines only
// in transport: HTTP/1.1 request/response over TLS instead of a binary wire protocol, so this
// engine terminates HTTP itself rather than a length-prefixed frame format.
//
// Scope: structured API calls (get/describe/logs/apply/delete/patch/...) are classified and
// masked here; see docs/kubernetes.md. Interactive subresources (exec/attach/port-forward) are
// blocked unless the session credential explicitly allows interactive exec, in which case the
// upgraded stream is relayed raw and unmasked — there is no structured request/response to mask
// once the connection stops speaking HTTP.
package k8sapi

import (
	"net/http"
	"strings"
)

// interactiveSubresources are Kubernetes API subresources that upgrade to a bidirectional stream
// (SPDY/WebSocket) rather than making one structured request/response — never brokered. "cp" has no
// dedicated API subresource; it is implemented client-side on top of "exec", which is already
// blocked.
var interactiveSubresources = map[string]bool{
	"exec":        true,
	"attach":      true,
	"portforward": true,
	// "proxy" is not interactive, but it tunnels arbitrary HTTP to a pod /
	// service: the response is whatever that workload serves, in any format,
	// so it cannot be masked as a structured API response. Fail closed.
	"proxy": true,
}

// blockedDeleteTargets mirrors internal/agent/k8sexec/policy.go's cluster-wide-delete blocklist,
// re-expressed against the API resource plural in the URL path instead of a kubectl CLI argument.
var blockedDeleteTargets = map[string]bool{
	"namespaces":                true,
	"customresourcedefinitions": true,
	"nodes":                     true,
}

// writeMethods are HTTP methods that mutate cluster state.
var writeMethods = map[string]bool{
	http.MethodPost:   true,
	http.MethodPut:    true,
	http.MethodPatch:  true,
	http.MethodDelete: true,
}

// Decision is the outcome of classifying one proxied request.
type Decision struct {
	ReadOnly bool
	Blocked  bool
	Reason   string
	// Resource is the parsed API resource plural (e.g. "pods", "deployments"), when known.
	Resource string
	// Subresource is the segment after {resource}/{name} (e.g. "log"), when present.
	Subresource string
	// Verb is the Kubernetes verb the method maps to
	// (get|list|watch|create|update|patch|delete).
	Verb string
	// Namespace is the parsed namespace ("" = cluster-scoped).
	Namespace string
}

// Classify decides whether to allow, and how to classify (read-only vs write), one incoming
// Kubernetes API request. path is the request URL path (e.g. "/api/v1/namespaces/default/pods").
func Classify(method, path string) Decision {
	return ClassifyQuery(method, path, "")
}

// ClassifyQuery is Classify plus the raw query, so watch=true maps
// to the watch verb instead of get/list.
func ClassifyQuery(method, path, rawQuery string) Decision {
	resource, name, subresource, namespace := parseResourceNameSubresourceNS(path)
	verb := verbFor(method, name, rawQuery)
	if interactiveSubresources[subresource] {
		return Decision{Blocked: true, Reason: "interactive subresource not brokered: " + subresource, Resource: resource, Subresource: subresource, Verb: verb, Namespace: namespace}
	}
	readOnly := !writeMethods[strings.ToUpper(method)]

	if strings.EqualFold(method, http.MethodDelete) && name == "" && blockedDeleteTargets[resource] {
		return Decision{Blocked: true, Reason: "cluster-wide delete not allowed: " + resource, Resource: resource, Verb: verb, Namespace: namespace}
	}

	return Decision{ReadOnly: readOnly, Resource: resource, Subresource: subresource, Verb: verb, Namespace: namespace}
}

// verbFor maps an HTTP method to the Kubernetes verb. A GET on a
// collection is list, on a named object get; watch=true is watch.
func verbFor(method, name, rawQuery string) string {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead:
		if strings.Contains(rawQuery, "watch=true") {
			return "watch"
		}
		if name == "" {
			return "list"
		}
		return "get"
	case http.MethodPost:
		return "create"
	case http.MethodPut:
		return "update"
	case http.MethodPatch:
		return "patch"
	case http.MethodDelete:
		return "delete"
	default:
		return strings.ToLower(method)
	}
}

// IsUpgradeRequest reports whether h asks to upgrade the HTTP connection (SPDY/WebSocket) — the
// transport interactive kubectl exec/attach/port-forward use. Even if a future path-based check
// were bypassed, an upgrade request is rejected outright: there is no structured request/response
// to mask or classify once the connection stops speaking HTTP.
func IsUpgradeRequest(h http.Header) bool {
	if strings.TrimSpace(h.Get("Upgrade")) != "" {
		return true
	}
	return strings.Contains(strings.ToLower(h.Get("Connection")), "upgrade")
}

// isUpgradeSubresource reports whether path targets an interactive
// exec/attach/port-forward subresource (proxy is blocked by Classify but is
// not an exec relay).
func isUpgradeSubresource(path string) bool {
	_, _, subresource := parseResourceNameSubresource(path)
	switch subresource {
	case "exec", "attach", "portforward":
		return true
	default:
		return false
	}
}

// lastSubresource returns the final path segment when it names a known subresource verb
// (".../pods/{name}/exec" -> "exec"); empty otherwise.
func lastSubresource(path string) string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return ""
	}
	segs := strings.Split(trimmed, "/")
	return segs[len(segs)-1]
}

// parseResourceAndName extracts (resource, name) from a Kubernetes API path. Handles both
// core (/api/v1/...) and grouped (/apis/{group}/{version}/...) forms, each optionally namespaced:
//
//	/api/v1/namespaces/{ns}/{resource}[/{name}[/{subresource}]]
//	/api/v1/{resource}[/{name}]
//	/apis/{group}/{version}/namespaces/{ns}/{resource}[/{name}]
//	/apis/{group}/{version}/{resource}[/{name}]
func parseResourceAndName(path string) (resource, name string) {
	resource, name, _ = parseResourceNameSubresource(path)
	return resource, name
}

// parseResourceNameSubresource is parseResourceAndName plus the subresource
// segment after {name} (".../pods/{name}/log" -> "log",
// ".../services/{name}/proxy/http" -> "proxy": proxy carries an arbitrary
// trailing path, so it is not the final segment).
func parseResourceNameSubresource(path string) (resource, name, subresource string) {
	resource, name, subresource, _ = parseResourceNameSubresourceNS(path)
	return resource, name, subresource
}

func parseResourceNameSubresourceNS(path string) (resource, name, subresource, namespace string) {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	var rest []string
	switch {
	case len(segs) >= 2 && segs[0] == "api":
		rest = segs[2:] // skip "api", version
	case len(segs) >= 3 && segs[0] == "apis":
		rest = segs[3:] // skip "apis", group, version
	default:
		return "", "", "", ""
	}
	if len(rest) >= 2 && rest[0] == "namespaces" {
		namespace = rest[1]
		rest = rest[2:] // skip "namespaces", {ns}
		// /api/v1/namespaces/{ns} itself: resource is namespaces.
		if len(rest) == 0 {
			return "namespaces", namespace, "", namespace
		}
	}
	if len(rest) >= 1 {
		resource = rest[0]
	}
	if len(rest) >= 2 {
		name = rest[1]
	}
	if len(rest) >= 3 {
		subresource = rest[2]
	}
	return resource, name, subresource, namespace
}
