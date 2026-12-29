package k8smask

import (
	"reflect"
	"strings"
	"testing"
)

func TestMaskValueScalarsAndNil(t *testing.T) {
	if MaskValue(nil) != nil {
		t.Fatal("nil")
	}
	if MaskValue(42) != 42 || MaskValue(true) != true || MaskValue(1.5) != 1.5 {
		t.Fatal("scalar passthrough")
	}
	if got := MaskValue("plain text"); got != "plain text" {
		t.Fatalf("got %v", got)
	}
}

func TestMaskValueTopLevelListInheritsForcedKind(t *testing.T) {
	out := MaskValueAs([]any{map[string]any{"data": map[string]any{"k": "v1"}}}, "Secret")
	m := out.([]any)[0].(map[string]any)["data"].(map[string]any)
	if m["k"] != Redacted {
		t.Fatalf("got %v", m)
	}
}

func TestMaskValueSecretListItemsWithoutKind(t *testing.T) {
	out := MaskValue(map[string]any{"kind": "SecretList", "items": []any{
		map[string]any{"data": map[string]any{"a": "x", "empty": ""}},
	}})
	item := out.(map[string]any)["items"].([]any)[0].(map[string]any)["data"].(map[string]any)
	if item["a"] != Redacted || item["empty"] != "" {
		t.Fatalf("got %v", item)
	}
}

func TestMaskValueConfigMapNonMapDataRedactedWholly(t *testing.T) {
	out := MaskValue(map[string]any{"kind": "ConfigMap", "data": "raw-blob", "binaryData": []any{"a", 7, nil}})
	m := out.(map[string]any)
	if m["data"] != Redacted {
		t.Fatalf("data=%v", m["data"])
	}
	if !reflect.DeepEqual(m["binaryData"], []any{Redacted, Redacted, nil}) {
		t.Fatalf("binaryData=%v", m["binaryData"])
	}
}

func TestMaskValueEnvNonListAndNonMapEntries(t *testing.T) {
	out := MaskValue(map[string]any{"env": "not-a-list"})
	if out.(map[string]any)["env"] != "not-a-list" {
		t.Fatalf("got %v", out)
	}
	out = MaskValue(map[string]any{"env": []any{"junk", map[string]any{"name": "API_TOKEN", "value": "s3cr3t-value"}, map[string]any{"name": "MODE", "value": "prod"}}})
	list := out.(map[string]any)["env"].([]any)
	if list[0] != "junk" {
		t.Fatalf("junk entry %v", list[0])
	}
	if list[1].(map[string]any)["value"] != Redacted {
		t.Fatalf("sensitive env %v", list[1])
	}
	if list[2].(map[string]any)["value"] != "prod" {
		t.Fatalf("plain env %v", list[2])
	}
}

func TestMaskValueReferenceKeysPreservedSensitiveRedacted(t *testing.T) {
	out := MaskValue(map[string]any{
		"secretName": "my-secret", "tlsSecretName": "tls-one",
		"password": "hunter2", "nested": map[string]any{"api_key": "abc123", "count": 3},
	}).(map[string]any)
	if out["secretName"] != "my-secret" || out["tlsSecretName"] != "tls-one" {
		t.Fatalf("refs %v", out)
	}
	if out["password"] != Redacted {
		t.Fatalf("password %v", out)
	}
	nested := out["nested"].(map[string]any)
	if nested["api_key"] != Redacted || nested["count"] != 3 {
		t.Fatalf("nested %v", nested)
	}
}

func TestMaskValueLastAppliedUnparseableFallsBackToTextMask(t *testing.T) {
	out := MaskValue(map[string]any{
		"kubectl.kubernetes.io/last-applied-configuration": "not json password=hunter2",
	}).(map[string]any)
	v := out["kubectl.kubernetes.io/last-applied-configuration"].(string)
	if strings.Contains(v, "hunter2") {
		t.Fatalf("leaked: %s", v)
	}
}

func TestMaskValueDoesNotMutateInput(t *testing.T) {
	in := map[string]any{"kind": "Secret", "data": map[string]any{"k": "v"}}
	_ = MaskValue(in)
	if in["data"].(map[string]any)["k"] != "v" {
		t.Fatal("input mutated")
	}
}

func TestIsSensitiveKeyNormalization(t *testing.T) {
	for _, k := range []string{"api-key", "API_KEY", "apiKey", "pwd", "auth", "tls.key", "dbPassword", "x-auth-token"} {
		if !IsSensitiveKey(k) {
			t.Errorf("%q should be sensitive", k)
		}
	}
	for _, k := range []string{"name", "image", "replicas", "author", "monkey", ""} {
		if IsSensitiveKey(k) {
			t.Errorf("%q should not be sensitive", k)
		}
	}
}

func TestMaskJSONEmptyAndWhitespace(t *testing.T) {
	for _, raw := range []string{"", "  \n "} {
		out, err := MaskJSON([]byte(raw), "")
		if err != nil || string(out) != raw {
			t.Fatalf("MaskJSON(%q)=%q,%v", raw, out, err)
		}
	}
}
