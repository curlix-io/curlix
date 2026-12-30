package config

import (
	"strings"
	"testing"
)

func TestPluginsTopLevelYAML(t *testing.T) {
	t.Setenv("DEMO_JUDGE_TOKEN", "judge-token-1")
	raw := []byte(`
plugins:
  - name: guard
    protocol: wasm
    module: /etc/curlix/guard.wasm
    sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    hooks: [safety_rule, mask]
    on_error: hold
    timeout: 1s
  - name: http-judge
    protocol: http
    url: https://judge.internal/judge
    hooks: [judge]
    on_error: deny
    token: {env: DEMO_JUDGE_TOKEN}
  - name: grpc-judge
    protocol: grpc
    url: grpcs://judge.internal:443
    hooks: [judge]
agent:
  plugins:
    - name: legacy
      path: /etc/curlix/legacy.wasm
      sha256: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
      enforced: false
      onError: deny
`)
	values, _, _, err := ParseConfigYAML(raw)
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	plugins, ok := values["CURLIX_AGENT_PLUGINS"]
	if !ok {
		t.Fatal("plugins not resolved")
	}
	for _, want := range []string{
		`"name":"guard"`, `"protocol":"wasm"`, `"module":"/etc/curlix/guard.wasm"`,
		`"sha256":"aaaa`, `"hooks":["safety_rule","mask"]`, `"onError":"hold"`,
		`"name":"http-judge"`, `"protocol":"http"`, `"url":"https://judge.internal/judge"`,
		`"onError":"deny"`, `"token":"judge-token-1"`,
		`"name":"grpc-judge"`, `"protocol":"grpc"`, `"url":"grpcs://judge.internal:443"`,
		`"name":"legacy"`, `"module":"/etc/curlix/legacy.wasm"`, `"enforced":false`, `"onError":"deny"`,
	} {
		if !strings.Contains(plugins.value, want) {
			t.Errorf("plugins JSON missing %s: %s", want, plugins.value)
		}
	}
	if !isSecretKey("CURLIX_AGENT_PLUGINS") {
		t.Error("plugins value carries judge tokens and must be secret")
	}
}

func TestPluginsYAMLErrorsFailClosed(t *testing.T) {
	for name, raw := range map[string]string{
		"wasm without sha256": `
plugins:
  - name: guard
    module: /etc/curlix/guard.wasm
`,
		"legacy wasm without sha256": `
agent:
  plugins:
    - name: guard
      path: /etc/curlix/guard.wasm
`,
		"module path disagree": `
plugins:
  - name: guard
    module: /etc/curlix/a.wasm
    path: /etc/curlix/b.wasm
    sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
`,
		"on_error disagree": `
plugins:
  - name: guard
    module: /etc/curlix/guard.wasm
    sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    on_error: deny
    onError: hold
`,
		"duplicate names": `
plugins:
  - name: guard
    module: /etc/curlix/a.wasm
    sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
agent:
  plugins:
    - name: guard
      path: /etc/curlix/b.wasm
      sha256: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
`,
		"unknown protocol": `
plugins:
  - name: guard
    protocol: exec
    module: /etc/curlix/guard.wasm
    sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
`,
		"unknown hook": `
plugins:
  - name: guard
    module: /etc/curlix/guard.wasm
    sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    hooks: [nope]
`,
		"bad on_error": `
plugins:
  - name: guard
    module: /etc/curlix/guard.wasm
    sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    on_error: allow
`,
		"http mask hook": `
plugins:
  - name: judge
    protocol: http
    url: https://judge.internal/judge
    hooks: [mask]
`,
		"http plaintext remote": `
plugins:
  - name: judge
    protocol: http
    url: http://judge.internal/judge
    hooks: [judge]
`,
		"grpc plaintext remote": `
plugins:
  - name: judge
    protocol: grpc
    url: grpc://judge.internal:50051
    hooks: [judge]
`,
		"judge token secret missing": `
plugins:
  - name: judge
    protocol: http
    url: https://judge.internal/judge
    hooks: [judge]
    token: {env: MISSING_JUDGE_TOKEN_XYZ}
`,
		"unknown plugin field": `
plugins:
  - name: guard
    module: /etc/curlix/guard.wasm
    sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    bogus: true
`,
	} {
		if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
			t.Errorf("%s: ParseConfigYAML must error", name)
		}
	}
}
