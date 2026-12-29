package k8sapi

import (
	"encoding/json"
	"strings"
	"testing"
)

func mustMask(t *testing.T, raw []byte) []byte {
	t.Helper()
	out, err := maskSecretJSON(raw)
	if err != nil {
		t.Fatalf("maskSecretJSON(%s): %v", raw, err)
	}
	return out
}

func TestMaskSecretJSONRedactsSecretData(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"kind": "Secret",
		"data": map[string]any{"password": "cGFzcw=="},
	})
	var out map[string]any
	if err := json.Unmarshal(mustMask(t, raw), &out); err != nil {
		t.Fatalf("unmarshal masked output: %v", err)
	}
	data := out["data"].(map[string]any)
	if data["password"] != redacted {
		t.Fatalf("expected password redacted, got %v", data["password"])
	}
}

func TestMaskSecretJSONLeavesNonSecretsAlone(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"kind": "ConfigMap",
		"data": map[string]any{"config": "value"},
	})
	var out map[string]any
	if err := json.Unmarshal(mustMask(t, raw), &out); err != nil {
		t.Fatalf("unmarshal masked output: %v", err)
	}
	data := out["data"].(map[string]any)
	if data["config"] != "value" {
		t.Fatalf("expected ConfigMap data untouched, got %v", data["config"])
	}
}

// Fail-closed: non-JSON and malformed bodies must not pass through raw;
// masking cannot inspect them.
func TestMaskSecretJSONFailsClosed(t *testing.T) {
	for _, raw := range [][]byte{[]byte("not json"), []byte("{not valid json")} {
		if _, err := maskSecretJSON(raw); err == nil {
			t.Fatalf("expected error for %q, got raw passthrough", raw)
		}
	}
}

func TestMaskSecretJSONEmptyPassthrough(t *testing.T) {
	raw := []byte("   ")
	out, err := maskSecretJSON(raw)
	if err != nil || string(out) != string(raw) {
		t.Fatalf("expected empty/whitespace passthrough, got %q err=%v", out, err)
	}
}

func TestMaskSecretFieldsScalarPassthrough(t *testing.T) {
	for _, v := range []any{"plain string", 42.0, true, nil} {
		if got := maskSecretFields(v); got != v {
			t.Fatalf("expected scalar %v passthrough unchanged, got %v", v, got)
		}
	}
}

func TestMaskSecretJSONListOfSecrets(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"kind": "List",
		"items": []any{
			map[string]any{"kind": "Secret", "data": map[string]any{"k": "v"}},
			map[string]any{"kind": "ConfigMap", "data": map[string]any{"k": "v"}},
		},
	})
	var out map[string]any
	if err := json.Unmarshal(mustMask(t, raw), &out); err != nil {
		t.Fatalf("unmarshal masked output: %v", err)
	}
	items := out["items"].([]any)
	secretData := items[0].(map[string]any)["data"].(map[string]any)
	if secretData["k"] != redacted {
		t.Fatalf("expected Secret item data redacted, got %v", secretData["k"])
	}
	cmData := items[1].(map[string]any)["data"].(map[string]any)
	if cmData["k"] != "v" {
		t.Fatalf("expected ConfigMap item data untouched, got %v", cmData["k"])
	}
}

func TestMaskResponseBodyFailClosedAndLogs(t *testing.T) {
	// Protobuf/YAML/table API response: withheld, not forwarded raw.
	for _, ct := range []string{"application/vnd.kubernetes.protobuf", "application/yaml", "text/plain"} {
		if _, err := maskResponseBody([]byte("password: hunter2"), ct, "/api/v1/namespaces/default/secrets/s"); err == nil {
			t.Fatalf("content-type %s: expected fail-closed error", ct)
		}
	}
	// Secret body without kind is masked from the request resource.
	out, err := maskResponseBody([]byte(`{"data":{"p":"cGFzcw=="}}`), "application/json", "/api/v1/namespaces/default/secrets/s")
	if err != nil || strings.Contains(string(out), "cGFzcw==") {
		t.Fatalf("resource-forced secret masking failed: %s err=%v", out, err)
	}
	// Pod logs: text preserved, credentials redacted.
	out, err = maskResponseBody([]byte("ready\nDB_PASSWORD=hunter2\n"), "text/plain", "/api/v1/namespaces/default/pods/p/log")
	if err != nil || strings.Contains(string(out), "hunter2") || !strings.Contains(string(out), "ready") {
		t.Fatalf("log masking failed: %s err=%v", out, err)
	}
	// Watch stream: every object masked.
	stream := "{\"object\":{\"kind\":\"Secret\",\"data\":{\"p\":\"cGFzcw==\"}}}\n{\"object\":{\"kind\":\"Secret\",\"data\":{\"p\":\"cGFzcw==\"}}}"
	out, err = maskResponseBody([]byte(stream), "application/json;stream=watch", "/api/v1/namespaces/default/secrets")
	if err != nil || strings.Contains(string(out), "cGFzcw==") {
		t.Fatalf("watch masking failed: %s err=%v", out, err)
	}
}
