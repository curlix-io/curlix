package config

import (
	"strings"
	"testing"
)

func TestSimpleListenerExtensions(t *testing.T) {
	t.Setenv("CURLIX_TEST_POOL_A", "pool-token-a")
	t.Setenv("CURLIX_TEST_POOL_B", "pool-token-b")
	t.Setenv("CURLIX_TEST_SSH_PW_A", "ssh-pw-a")
	t.Setenv("CURLIX_TEST_SSH_PW_B", "ssh-pw-b")
	t.Setenv("CURLIX_TEST_CALLER_PW", "caller-pw")
	t.Setenv("CURLIX_TEST_APPROVER", "approver-token-0123456789")
	values, _, _, err := ParseConfigYAML([]byte(`
mask:
  entities: [EMAIL_ADDRESS]
policy:
  approver_token: {env: CURLIX_TEST_APPROVER}
  approver_listen: 127.0.0.1:18091
  rules:
    - {name: no-delete-tool, type: mcp_tool, tool: "delete_*"}
    - {name: no-sudo, type: ssh_command, command: "sudo *"}
    - {name: no-k8s-delete, type: kubernetes, verb: delete, namespace: prod}
listeners:
  - name: api
    protocol: http
    listen: 127.0.0.1:18080
    upstream: https://api.internal/v1
    caller_name: team
    google_identity: {audience: client-1, allowed_domains: [example.com]}
    labels: {env: prod, team: payments}
    credential_pool:
      strategy: least_used
      cooldown: 45s
      credentials:
        - {name: a, token: {env: CURLIX_TEST_POOL_A}}
        - {name: b, token: {env: CURLIX_TEST_POOL_B}}
    policy_override:
      rules:
        - {name: api-admin, type: http_resource, resource: "/admin/*"}
    mask_override: {entities: [EMAIL_ADDRESS, CREDIT_CARD], fields: [token]}
  - name: tools
    protocol: mcp
    listen: 127.0.0.1:18090
    upstream: https://tools.internal/mcp
    caller_name: team
    google_identity: {audience: client-1, allowed_domains: [example.com]}
    labels: {env: prod}
    allow_tools: [read_*]
  - name: bastion
    protocol: ssh
    listen: 127.0.0.1:12222
    upstream: host.internal:22
    upstream_host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleHostKeyMaterial0123456789ab"
    caller_name: alice
    caller_password: {env: CURLIX_TEST_CALLER_PW}
    labels: {env: prod}
    credential_pool:
      credentials:
        - {name: a, username: svc, password: {env: CURLIX_TEST_SSH_PW_A}}
        - {name: b, username: svc2, password: {env: CURLIX_TEST_SSH_PW_B}}
  - name: orders
    protocol: postgres
    listen: 127.0.0.1:15432
    upstream: db.internal:5432
    labels: {env: prod}
    policy_override:
      rules:
        - {name: orders-payments, type: table, table: payments, access: write}
  - name: cluster
    protocol: kubernetes
    listen: 127.0.0.1:18443
    upstream: kubernetes.default.svc:443
    credential_exchange_url: https://control.internal/k8s/exchange
    client_tls_self_signed: true
    labels: {env: prod}
    policy_override:
      rules:
        - {name: cluster-secrets, type: kubernetes, verb: get, resource: secrets}
`))
	if err != nil {
		t.Fatal(err)
	}
	httpJSON := values["CURLIX_AGENT_HTTP_LISTENERS"].value
	for _, want := range []string{`"googleIdentity"`, `"allowedDomains":["example.com"]`,
		`"credentialPool"`, `"least_used"`, `"labels":{"env":"prod","team":"payments"}`,
		`"policyOverride"`, `"maskOverride"`, `"caller":"team"`} {
		if !strings.Contains(httpJSON, want) {
			t.Errorf("http listeners missing %s: %s", want, httpJSON)
		}
	}
	mcpJSON := values["CURLIX_AGENT_MCP_LISTENERS"].value
	for _, want := range []string{`"rulePolicy"`, `"mcp_tool"`, `"googleIdentity"`} {
		if !strings.Contains(mcpJSON, want) {
			t.Errorf("mcp listeners missing %s: %s", want, mcpJSON)
		}
	}
	sshJSON := values["CURLIX_AGENT_SSH_LISTENERS"].value
	for _, want := range []string{`"rulePolicy"`, `"ssh_command"`, `"credentialPool"`, `"svc2"`} {
		if !strings.Contains(sshJSON, want) {
			t.Errorf("ssh listeners missing %s: %s", want, sshJSON)
		}
	}
	optsJSON := values[ListenerOptionsEnvKey].value
	for _, want := range []string{`"orders"`, `"cluster"`, `"policyOverride"`, `"env":"prod"`} {
		if !strings.Contains(optsJSON, want) {
			t.Errorf("listener options missing %s: %s", want, optsJSON)
		}
	}
	gateJSON := values["CURLIX_AGENT_STATEMENT_GATE"].value
	for _, want := range []string{`"kubernetes"`, `"verb":"delete"`} {
		if !strings.Contains(gateJSON, want) {
			t.Errorf("gate missing %s: %s", want, gateJSON)
		}
	}
}

func TestSimpleListenerExtensionErrors(t *testing.T) {
	t.Setenv("CURLIX_TEST_POOL_A", "pool-token-a")
	cases := map[string]string{
		"pool on postgres": `
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db:5432,
     credential_pool: {credentials: [{name: a, token: {env: CURLIX_TEST_POOL_A}}, {name: b, token: {env: CURLIX_TEST_POOL_A}}]}}
`,
		"google on ssh": `
listeners:
  - {name: s, protocol: ssh, listen: 127.0.0.1:12222, upstream: h:22,
     google_identity: {audience: x}}
`,
		"mask override drops global": `
mask: {entities: [EMAIL_ADDRESS, US_SSN]}
listeners:
  - {name: api, protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal,
     caller_token: {env: CURLIX_TEST_POOL_A}, mask_override: {entities: [EMAIL_ADDRESS]}}
`,
		"observe override loosens": `
policy:
  rules: [{name: g, type: table, table: payments}]
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db:5432,
     policy_override: {mode: observe, rules: [{name: o, type: table, table: orders}]}}
`,
		"inline pool secret": `
listeners:
  - {name: api, protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal,
     caller_token: {env: CURLIX_TEST_POOL_A},
     credential_pool: {credentials: [{name: a, token: inline-secret}, {name: b, token: {env: CURLIX_TEST_POOL_A}}]}}
`,
		"reserved label": `
listeners:
  - {name: db, protocol: postgres, listen: 127.0.0.1:15432, upstream: db:5432,
     labels: {protocol: ssh}}
`,
		"google jwks off allowlist": `
listeners:
  - {name: api, protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal,
     google_identity: {audience: x, jwks_url: "https://evil.example/jwks"}}
`,
	}
	for name, yaml := range cases {
		if _, _, _, err := ParseConfigYAML([]byte(yaml)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestAdvancedListenerExtensions(t *testing.T) {
	t.Setenv("CURLIX_TEST_POOL_A", "pool-token-a")
	t.Setenv("CURLIX_TEST_POOL_B", "pool-token-b")
	t.Setenv("CURLIX_TEST_CALLER", "caller-token-0123456789")
	values, _, _, err := ParseConfigYAML([]byte(`
agent:
  httpListeners:
    - name: api
      listen: 127.0.0.1:18080
      upstream: https://api.internal
      labels: {env: prod}
      googleIdentity: {audience: client-1, allowedDomains: [example.com], caller: team}
      credentialPool:
        credentials:
          - {name: a, token: {env: CURLIX_TEST_POOL_A}}
          - {name: b, token: {env: CURLIX_TEST_POOL_B}}
      policyOverride:
        rules: [{name: o, type: http_resource, resource: "/admin/*"}]
      maskOverride: {entities: [CREDIT_CARD]}
      callers:
        - {name: team}
  mcpListeners:
    - name: tools
      listen: 127.0.0.1:18090
      upstream: https://tools.internal/mcp
      labels: {env: prod}
      rulePolicy:
        rules: [{name: no-delete, type: mcp_tool, tool: "delete_*"}]
      callers:
        - {name: agent, token: {env: CURLIX_TEST_CALLER}}
      tools: [{name: "read_*", action: allow}]
`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(values["CURLIX_AGENT_HTTP_LISTENERS"].value, `"googleIdentity"`) {
		t.Errorf("advanced http: %s", values["CURLIX_AGENT_HTTP_LISTENERS"].value)
	}
	if !strings.Contains(values["CURLIX_AGENT_MCP_LISTENERS"].value, `"mcp_tool"`) {
		t.Errorf("advanced mcp: %s", values["CURLIX_AGENT_MCP_LISTENERS"].value)
	}
	// Advanced native target rejects credentialPool.
	_, _, _, err = ParseConfigYAML([]byte(`
targets:
  - name: db
    addr: db:5432
    dbType: postgres
    listen: 127.0.0.1:15432
    credentialPool:
      credentials:
        - {name: a, token: {env: CURLIX_TEST_POOL_A}}
        - {name: b, token: {env: CURLIX_TEST_POOL_B}}
`))
	if err == nil {
		t.Fatal("credentialPool on native target must fail")
	}
}

func TestListenerExtensionMoreErrors(t *testing.T) {
	t.Setenv("CURLIX_TEST_POOL_A", "pool-token-a")
	t.Setenv("CURLIX_TEST_POOL_B", "pool-token-b")
	cases := map[string]string{
		"pool plus upstream token": `
listeners:
  - {name: api, protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal,
     caller_token: {env: CURLIX_TEST_POOL_A}, upstream_token: {env: CURLIX_TEST_POOL_A},
     credential_pool: {credentials: [{name: a, token: {env: CURLIX_TEST_POOL_A}}, {name: b, token: {env: CURLIX_TEST_POOL_B}}]}}
`,
		"pool plus ssh upstream user": `
listeners:
  - {name: s, protocol: ssh, listen: 127.0.0.1:12222, upstream: h:22, upstream_user: svc,
     credential_pool: {credentials: [{name: a, username: u, password: {env: CURLIX_TEST_POOL_A}}, {name: b, username: u, password: {env: CURLIX_TEST_POOL_B}}]}}
`,
		"http hold override no approver": `
listeners:
  - {name: api, protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal,
     caller_token: {env: CURLIX_TEST_POOL_A},
     policy_override: {rules: [{name: h, type: http_resource, resource: "/admin/*", action: hold}]}}
`,
		"mcp hold rule no approver": `
listeners:
  - {name: tools, protocol: mcp, listen: 127.0.0.1:18090, upstream: https://tools.internal/mcp,
     caller_token: {env: CURLIX_TEST_POOL_A}, allow_tools: ["read_*"],
     policy_override: {rules: [{name: h, type: mcp_tool, tool: "delete_*", action: hold}]}}
`,
		"bad pool credential ref": `
listeners:
  - {name: api, protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal,
     caller_token: {env: CURLIX_TEST_POOL_A},
     credential_pool: {credentials: [{name: a, token: {env: CURLIX_TEST_UNSET_XYZ}}, {name: b, token: {env: CURLIX_TEST_POOL_B}}]}}
`,
		"bad pool password ref": `
listeners:
  - {name: s, protocol: ssh, listen: 127.0.0.1:12222, upstream: h:22,
     credential_pool: {credentials: [{name: a, username: u, password: {env: CURLIX_TEST_UNSET_XYZ}}, {name: b, username: u, password: {env: CURLIX_TEST_POOL_B}}]}}
`,
		"pool one credential": `
listeners:
  - {name: api, protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal,
     caller_token: {env: CURLIX_TEST_POOL_A},
     credential_pool: {credentials: [{name: a, token: {env: CURLIX_TEST_POOL_A}}]}}
`,
		"bad policy override rule": `
listeners:
  - {name: api, protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal,
     caller_token: {env: CURLIX_TEST_POOL_A},
     policy_override: {rules: [{name: x, type: nope}]}}
`,
		"advanced google on ssh": `
agent:
  sshListeners:
    - {name: s, listen: 127.0.0.1:12222, upstream: h:22, googleIdentity: {audience: x}}
`,
		"advanced mask on native": `
targets:
  - {name: db, addr: db:5432, dbType: postgres, listen: 127.0.0.1:15432,
     maskOverride: {entities: [EMAIL_ADDRESS]}}
`,
		"advanced bad pool": `
agent:
  httpListeners:
    - name: api
      listen: 127.0.0.1:18080
      upstream: https://api.internal
      credentialPool: {credentials: [{name: a, token: {env: CURLIX_TEST_POOL_A}}]}
      callers: [{name: team, token: {env: CURLIX_TEST_POOL_A}}]
`,
		"advanced bad override": `
agent:
  httpListeners:
    - name: api
      listen: 127.0.0.1:18080
      upstream: https://api.internal
      policyOverride: {rules: [{name: x, type: nope}]}
      callers: [{name: team, token: {env: CURLIX_TEST_POOL_A}}]
`,
		"advanced mcp bad rulePolicy": `
agent:
  mcpListeners:
    - name: tools
      listen: 127.0.0.1:18090
      upstream: https://tools.internal/mcp
      rulePolicy: {rules: [{name: x, type: nope}]}
      callers: [{name: team, token: {env: CURLIX_TEST_POOL_A}}]
      tools: [{name: "read_*", action: allow}]
`,
		"advanced ssh bad rulePolicy": `
agent:
  sshListeners:
    - name: s
      listen: 127.0.0.1:12222
      upstream: h:22
      upstreamUser: svc
      upstreamPassword: {env: CURLIX_TEST_POOL_A}
      upstreamHostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleHostKeyMaterial0123456789ab"
      rulePolicy: {rules: [{name: x, type: nope}]}
      callers: [{name: alice, password: {env: CURLIX_TEST_POOL_A}}]
`,
	}
	for name, yaml := range cases {
		if _, _, _, err := ParseConfigYAML([]byte(yaml)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	// Advanced SSH rulePolicy + pool resolves.
	values, _, _, err := ParseConfigYAML([]byte(`
agent:
  sshListeners:
    - name: s
      listen: 127.0.0.1:12222
      upstream: h:22
      upstreamHostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleHostKeyMaterial0123456789ab"
      labels: {env: prod}
      rulePolicy: {rules: [{name: no-sudo, type: ssh_command, command: "sudo *"}]}
      credentialPool:
        credentials:
          - {name: a, username: svc, password: {env: CURLIX_TEST_POOL_A}}
          - {name: b, username: svc2, password: {env: CURLIX_TEST_POOL_B}}
      callers: [{name: alice, password: {env: CURLIX_TEST_POOL_A}}]
`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(values["CURLIX_AGENT_SSH_LISTENERS"].value, `"ssh_command"`) {
		t.Errorf("advanced ssh rulePolicy: %s", values["CURLIX_AGENT_SSH_LISTENERS"].value)
	}
}
