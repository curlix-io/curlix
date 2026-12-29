package k8sapi

import (
	"net/http"
	"strings"
	"testing"
)

func TestForceKindForResourceCases(t *testing.T) {
	cases := map[string]string{
		"secrets":    "Secret",
		"SECRETS":    "Secret",
		"Secrets":    "Secret",
		"configmaps": "ConfigMap",
		"ConfigMaps": "ConfigMap",
		"secret":     "",
		"pods":       "",
		"":           "",
	}
	for in, want := range cases {
		if got := forceKindForResource(in); got != want {
			t.Errorf("forceKindForResource(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsAPIPathCases(t *testing.T) {
	for _, p := range []string{"/api", "/apis", "/api/v1/pods", "/apis/apps/v1/deployments"} {
		if !isAPIPath(p) {
			t.Errorf("isAPIPath(%q) = false", p)
		}
	}
	for _, p := range []string{"", "/", "/healthz", "/metrics", "/apix/v1", "api/v1/pods"} {
		if isAPIPath(p) {
			t.Errorf("isAPIPath(%q) = true", p)
		}
	}
}

func TestMaskResponseBodyEmptyPassthrough(t *testing.T) {
	for _, body := range [][]byte{nil, {}, []byte("  \n\t ")} {
		out, err := maskResponseBody(body, "application/yaml", "/api/v1/secrets")
		if err != nil || string(out) != string(body) {
			t.Fatalf("empty body %q: out=%q err=%v", body, out, err)
		}
	}
}

func TestMaskResponseBodyAPISniffedJSONDespiteContentType(t *testing.T) {
	// A JSON-shaped body on an API path is masked structurally even when the
	// upstream mislabels the content type.
	out, err := maskResponseBody([]byte(` {"data":{"p":"cGFzcw=="}}`), "text/plain",
		"/api/v1/namespaces/default/secrets/s")
	if err != nil || strings.Contains(string(out), "cGFzcw==") {
		t.Fatalf("sniffed JSON not masked: %s err=%v", out, err)
	}
}

func TestMaskResponseBodyAPIMalformedJSONFailsClosed(t *testing.T) {
	if out, err := maskResponseBody([]byte(`{"data":`), "application/json", "/api/v1/secrets"); err == nil || out != nil {
		t.Fatalf("malformed JSON: out=%s err=%v, want nil + error", out, err)
	}
}

func TestMaskResponseBodyOmittedKindForcedByResource(t *testing.T) {
	// No kind in body; the secrets resource forces Secret masking, including
	// stringData. (A body that spoofs a different kind is NOT overridden
	// today -- see round-3 EVIDENCE findings; not locked in here.)
	out, err := maskResponseBody([]byte(`{"stringData":{"p":"hunter2-value"}}`),
		"application/json", "/api/v1/namespaces/default/secrets/s")
	if err != nil || strings.Contains(string(out), "hunter2-value") {
		t.Fatalf("forced secret masking failed: %s err=%v", out, err)
	}
}

func TestMaskResponseBodyConfigMapResourceKeepsPlainData(t *testing.T) {
	out, err := maskResponseBody([]byte(`{"data":{"config":"value"}}`),
		"application/json", "/api/v1/namespaces/default/configmaps/c")
	if err != nil || !strings.Contains(string(out), `"value"`) {
		t.Fatalf("configmap data should survive: %s err=%v", out, err)
	}
}

func TestMaskResponseBodyNonAPIPaths(t *testing.T) {
	// Discovery/health paths: JSON masked structurally, text pattern-redacted.
	out, err := maskResponseBody([]byte(`{"kind":"Secret","data":{"p":"cGFzcw=="}}`),
		"application/json", "/.well-known/openid-configuration")
	if err != nil || strings.Contains(string(out), "cGFzcw==") {
		t.Fatalf("non-API JSON not masked: %s err=%v", out, err)
	}
	// Sniffed JSON array with a text content type is still structural.
	out, err = maskResponseBody([]byte(`[{"kind":"Secret","data":{"p":"cGFzcw=="}}]`),
		"text/plain", "/metrics")
	if err != nil || strings.Contains(string(out), "cGFzcw==") {
		t.Fatalf("non-API sniffed JSON not masked: %s err=%v", out, err)
	}
	// Plain text is preserved apart from credential patterns.
	dummy := "dummy-sentinel-67890"
	out, err = maskResponseBody([]byte("up 1\napi_key="+dummy+"\n"), "text/plain", "/metrics")
	if err != nil || strings.Contains(string(out), dummy) || !strings.Contains(string(out), "up 1") {
		t.Fatalf("non-API text masking wrong: %s err=%v", out, err)
	}
}

func TestMaskResponseBodyLogSubresourceTreatsJSONAsText(t *testing.T) {
	dummy := "dummy-sentinel-67890"
	body := []byte(`{"msg":"ready","api_key":"` + dummy + `"}` + "\n")
	out, err := maskResponseBody(body, "application/json", "/api/v1/namespaces/default/pods/p/log")
	if err != nil || strings.Contains(string(out), dummy) || !strings.Contains(string(out), "ready") {
		t.Fatalf("log masking wrong: %s err=%v", out, err)
	}
}

func TestClassifyMethodCaseAndReadOnlyVerbs(t *testing.T) {
	if d := Classify("delete", "/api/v1/namespaces"); !d.Blocked {
		t.Fatalf("lowercase cluster-wide delete must block: %+v", d)
	}
	for _, m := range []string{"get", http.MethodHead, http.MethodOptions} {
		if d := Classify(m, "/api/v1/pods"); d.Blocked || !d.ReadOnly {
			t.Fatalf("%s should be read-only allowed: %+v", m, d)
		}
	}
	if d := Classify("patch", "/api/v1/pods/p"); d.ReadOnly {
		t.Fatalf("lowercase patch must be a write: %+v", d)
	}
}

func TestClassifyNamedAndUnknownPaths(t *testing.T) {
	// Deleting one named namespace is scoped, not cluster-wide.
	if d := Classify(http.MethodDelete, "/api/v1/namespaces/default"); d.Blocked {
		t.Fatalf("named namespace delete blocked: %+v", d)
	}
	if d := Classify(http.MethodGet, "/healthz"); d.Blocked || !d.ReadOnly || d.Resource != "" {
		t.Fatalf("unknown path classify = %+v", d)
	}
	// Interactive subresource stays blocked with a trailing path segment.
	if d := Classify(http.MethodGet, "/api/v1/namespaces/default/pods/p/exec/extra"); !d.Blocked {
		t.Fatalf("exec with trailing segment must block: %+v", d)
	}
}

func TestParseResourceNameSubresourceShapes(t *testing.T) {
	cases := []struct{ path, resource, name, sub string }{
		{"/apis/apps/v1/namespaces/default/deployments/web/scale", "deployments", "web", "scale"},
		{"/api/v1/pods", "pods", "", ""},
		{"/api/v1/namespaces", "namespaces", "", ""},
		{"/api/v1", "", "", ""},
		{"/apis/apps", "", "", ""},
		{"/apis/apps/v1", "", "", ""},
		{"", "", "", ""},
		{"/api/v1/namespaces/default/services/svc/proxy/http", "services", "svc", "proxy"},
	}
	for _, c := range cases {
		r, n, s := parseResourceNameSubresource(c.path)
		if r != c.resource || n != c.name || s != c.sub {
			t.Errorf("parse(%q) = %q,%q,%q want %q,%q,%q", c.path, r, n, s, c.resource, c.name, c.sub)
		}
	}
}

func TestLastSubresourceAndUpgradeSubresource(t *testing.T) {
	if got := lastSubresource("/api/v1/namespaces/default/pods/p/log/"); got != "log" {
		t.Fatalf("lastSubresource trailing slash = %q", got)
	}
	if got := lastSubresource("pods"); got != "pods" {
		t.Fatalf("lastSubresource single = %q", got)
	}
	for path, want := range map[string]bool{
		"/api/v1/namespaces/default/pods/p/exec":        true,
		"/api/v1/namespaces/default/pods/p/attach":      true,
		"/api/v1/namespaces/default/pods/p/portforward": true,
		"/api/v1/namespaces/default/pods/p/proxy":       false,
		"/api/v1/namespaces/default/pods/p/log":         false,
		"/api/v1/pods":                                  false,
	} {
		if got := isUpgradeSubresource(path); got != want {
			t.Errorf("isUpgradeSubresource(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestIsUpgradeRequestHeaderShapes(t *testing.T) {
	if IsUpgradeRequest(nil) {
		t.Fatal("nil header must not be an upgrade")
	}
	h := http.Header{}
	h.Set("Upgrade", "   ")
	if IsUpgradeRequest(h) {
		t.Fatal("whitespace-only Upgrade must not count")
	}
	h = http.Header{}
	h.Set("Connection", "keep-alive, Upgrade")
	if !IsUpgradeRequest(h) {
		t.Fatal("Connection token list with Upgrade must count")
	}
	h = http.Header{}
	h.Set("Connection", "keep-alive")
	if IsUpgradeRequest(h) {
		t.Fatal("keep-alive alone must not count")
	}
}
