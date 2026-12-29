package config

import (
	"strings"
	"testing"
)

// TestSimpleListenersAllInOne: one listeners: list fronts a database,
// an HTTP API, MCP tools, SSH, and Kubernetes from one Sidecar, with
// shared mask/policy/approver. HTTP first proves the database seed
// comes from the first database entry, not listeners[0].
func TestSimpleListenersAllInOne(t *testing.T) {
	t.Setenv("CURLIX_TEST_CALLER_TOKEN", "caller-token-0123456789")
	t.Setenv("CURLIX_TEST_UPSTREAM_TOKEN", "upstream-token-0123456789")
	t.Setenv("CURLIX_TEST_APPROVER_TOKEN", "approver-token-0123456789")
	t.Setenv("CURLIX_TEST_SSH_UPSTREAM_PW", "upstream-ssh-password")
	t.Setenv("CURLIX_TEST_SSH_CALLER_PW", "caller-ssh-password")
	values, role, _, err := ParseConfigYAML([]byte(`
mask:
  mode: strict
  entities: [EMAIL_ADDRESS, US_SSN]
  rules:
    - {entity: CREDIT_CARD}
    - {entities: [PHONE_NUMBER]}
policy:
  hold_at: 50
  block_at: 90
  approver_token: {env: CURLIX_TEST_APPROVER_TOKEN}
  approver_listen: 127.0.0.1:18091
  approval_ttl: 15m
  max_pending: 32
listeners:
  - name: api
    protocol: http
    listen: 127.0.0.1:18080
    upstream: https://api.internal:8443/v1
    caller_name: agent
    caller_token: {env: CURLIX_TEST_CALLER_TOKEN}
    upstream_token: {env: CURLIX_TEST_UPSTREAM_TOKEN}
    read_only: true
    write_action: hold
    allowed_paths: [/v1/*]
    blocked_paths: [/v1/admin/*]
    deny_words: [delete-bucket]
  - name: orders
    protocol: postgres
    listen: 127.0.0.1:15432
    upstream: db.internal:5432
  - name: billing
    protocol: mysql
    listen: 127.0.0.1:13306
    upstream: mysql.internal:3306
  - name: tools
    protocol: mcp
    listen: 127.0.0.1:18090
    upstream: https://tools.internal/mcp
    caller_token: {env: CURLIX_TEST_CALLER_TOKEN}
    allow_tools: [read_*]
    hold_tools: [delete_*]
    block_tools: [admin_*]
  - name: bastion
    protocol: ssh
    listen: 127.0.0.1:12222
    upstream: host.internal:22
    upstream_user: svc
    upstream_password: {env: CURLIX_TEST_SSH_UPSTREAM_PW}
    upstream_host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleHostKeyMaterial0123456789ab"
    host_key_file: /etc/curlix/ssh_host_ed25519_key
    caller_name: alice
    caller_password: {env: CURLIX_TEST_SSH_CALLER_PW}
    blocked_patterns: ['rm\s+-rf\s+/']
    hold_patterns: ['systemctl\s+(stop|restart)']
    approver_listen: 127.0.0.1:18092
  - name: cluster
    protocol: kubernetes
    listen: 127.0.0.1:18443
    upstream: kubernetes.default.svc:443
    credential_exchange_url: https://control.internal/k8s/exchange
    client_tls_cert_file: /etc/curlix/k8s-cert.pem
    client_tls_key_file: /etc/curlix/k8s-key.pem
`))
	if err != nil {
		t.Fatal(err)
	}
	if role != RoleSidecar {
		t.Errorf("role = %q, want sidecar", role)
	}
	want := map[string]string{
		"CURLIX_AGENT_UPSTREAM":                    "db.internal:5432",
		"CURLIX_AGENT_DB_TYPE":                     "postgres",
		"CURLIX_AGENT_LISTEN":                      "127.0.0.1:15432",
		"CURLIX_AGENT_K8S_API_LISTEN_ADDR":         "127.0.0.1:18443",
		"CURLIX_AGENT_K8S_API_UPSTREAM_ADDR":       "kubernetes.default.svc:443",
		"CURLIX_AGENT_K8S_CREDENTIAL_EXCHANGE_URL": "https://control.internal/k8s/exchange",
		"CURLIX_AGENT_K8S_CLIENT_TLS_CERT_FILE":    "/etc/curlix/k8s-cert.pem",
		"CURLIX_AGENT_K8S_CLIENT_TLS_KEY_FILE":     "/etc/curlix/k8s-key.pem",
	}
	for k, v := range want {
		if got := values[k].value; got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	targets := values["CURLIX_AGENT_TARGETS"].value
	for _, frag := range []string{`"name":"orders"`, `"name":"billing"`} {
		if !strings.Contains(targets, frag) {
			t.Errorf("targets missing %s: %s", frag, targets)
		}
	}
	for _, frag := range []string{`"name":"api"`, `"name":"tools"`, `"name":"bastion"`, `"name":"cluster"`} {
		if strings.Contains(targets, frag) {
			t.Errorf("non-database listener leaked into targets: %s", targets)
		}
	}
	httpJSON := values["CURLIX_AGENT_HTTP_LISTENERS"].value
	for _, frag := range []string{
		`"name":"api"`, `"token":"caller-token-0123456789"`, `"upstreamToken":"upstream-token-0123456789"`,
		`"readOnly":true`, `"writeAction":"hold"`, `"denyWords":["delete-bucket"]`,
		`"entities":["EMAIL_ADDRESS","US_SSN","CREDIT_CARD","PHONE_NUMBER"]`,
		`"holdAt":50`, `"blockAt":90`, `"approverToken":"approver-token-0123456789"`,
		`"approvalTtl":"15m"`, `"maxPending":32`,
	} {
		if !strings.Contains(httpJSON, frag) {
			t.Errorf("http listeners JSON missing %s: %s", frag, httpJSON)
		}
	}
	mcpJSON := values["CURLIX_AGENT_MCP_LISTENERS"].value
	for _, frag := range []string{
		`"name":"tools"`, `{"action":"allow","name":"read_*"}`,
		`{"action":"hold","name":"delete_*"}`, `{"action":"block","name":"admin_*"}`,
		`"defaultAction":"block"`, `"approverToken":"approver-token-0123456789"`,
	} {
		if !strings.Contains(mcpJSON, frag) {
			t.Errorf("mcp listeners JSON missing %s: %s", frag, mcpJSON)
		}
	}
	sshJSON := values["CURLIX_AGENT_SSH_LISTENERS"].value
	for _, frag := range []string{
		`"name":"bastion"`, `"upstreamUser":"svc"`, `"upstreamPassword":"upstream-ssh-password"`,
		`"password":"caller-ssh-password"`, `"holdAt":50`, `"blockAt":90`,
		`"approverToken":"approver-token-0123456789"`, `"approverListen":"127.0.0.1:18092"`,
		`"hostKeyFile":"/etc/curlix/ssh_host_ed25519_key"`,
	} {
		if !strings.Contains(sshJSON, frag) {
			t.Errorf("ssh listeners JSON missing %s: %s", frag, sshJSON)
		}
	}
}

// TestSimpleListenersVariants: ssh key-file + authorized-keys form,
// k8s self-signed form, mask off, and no policy at all.
func TestSimpleListenersVariants(t *testing.T) {
	t.Setenv("CURLIX_TEST_CALLER_TOKEN", "caller-token-0123456789")
	values, _, _, err := ParseConfigYAML([]byte(`
mask: {enabled: false}
listeners:
  - {name: api, protocol: http, listen: 127.0.0.1:18080, upstream: http://127.0.0.1:18081, caller_token: {env: CURLIX_TEST_CALLER_TOKEN}}
  - name: bastion
    protocol: ssh
    listen: 127.0.0.1:12222
    upstream: host.internal:22
    upstream_user: svc
    upstream_key_file: /etc/curlix/upstream_key
    upstream_host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleHostKeyMaterial0123456789ab"
    authorized_keys: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleCallerKeyMaterial0123456789 alice"]
  - name: cluster
    protocol: k8s
    listen: 127.0.0.1:18443
    upstream: kubernetes.default.svc:443
    credential_exchange_url: https://control.internal/k8s/exchange
    client_tls_self_signed: true
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := values["CURLIX_AGENT_K8S_CLIENT_TLS_SELF_SIGNED"].value; got != "true" {
		t.Errorf("k8s self-signed = %q", got)
	}
	if !strings.Contains(values["CURLIX_AGENT_HTTP_LISTENERS"].value, `"enabled":false`) {
		t.Errorf("mask off must reach http masking: %s", values["CURLIX_AGENT_HTTP_LISTENERS"].value)
	}
	sshJSON := values["CURLIX_AGENT_SSH_LISTENERS"].value
	for _, frag := range []string{`"upstreamKeyFile":"/etc/curlix/upstream_key"`, `"authorizedKeys":[`} {
		if !strings.Contains(sshJSON, frag) {
			t.Errorf("ssh JSON missing %s: %s", frag, sshJSON)
		}
	}
	// mask mode off (not enabled:false) also disables http masking.
	values, _, _, err = ParseConfigYAML([]byte("mask: {mode: off}\nlisteners:\n  - {protocol: mcp, listen: 127.0.0.1:18090, upstream: https://tools.internal/mcp, caller_token: {env: CURLIX_TEST_CALLER_TOKEN}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(values["CURLIX_AGENT_MCP_LISTENERS"].value, `"enabled":false`) {
		t.Errorf("mask mode off must reach mcp masking: %s", values["CURLIX_AGENT_MCP_LISTENERS"].value)
	}
}

// TestSimpleListenersErrors: every fail-closed branch names the fix.
func TestSimpleListenersErrors(t *testing.T) {
	t.Setenv("CURLIX_TEST_CALLER_TOKEN", "caller-token-0123456789")
	t.Setenv("CURLIX_TEST_APPROVER_TOKEN", "approver-token-0123456789")
	sshBase := "listeners:\n  - name: bastion\n    protocol: ssh\n    listen: 127.0.0.1:12222\n    upstream: host.internal:22\n"
	cases := map[string]struct{ doc, want string }{
		"targets mix":           {"listeners:\n  - {protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal, caller_token: {env: CURLIX_TEST_CALLER_TOKEN}}\ntargets:\n  - {name: db, addr: db.internal:5432}\n", "listeners and targets both set"},
		"http advanced mix":     {"listeners:\n  - {protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal, caller_token: {env: CURLIX_TEST_CALLER_TOKEN}}\nagent:\n  httpListeners:\n    - {name: api, listen: 127.0.0.1:18081, upstream: https://api.internal}\n", "agent.httpListeners both set"},
		"mcp advanced mix":      {"listeners:\n  - {protocol: mcp, listen: 127.0.0.1:18090, upstream: https://tools.internal/mcp, caller_token: {env: CURLIX_TEST_CALLER_TOKEN}}\nagent:\n  mcpListeners:\n    - {name: tools, listen: 127.0.0.1:18091, upstream: https://tools.internal/mcp}\n", "agent.mcpListeners both set"},
		"ssh advanced mix":      {sshBase + "    upstream_user: svc\nagent:\n  sshListeners:\n    - {name: b, listen: 127.0.0.1:12223, upstream: host.internal:22}\n", "agent.sshListeners both set"},
		"k8s advanced mix":      {"listeners:\n  - {protocol: kubernetes, listen: 127.0.0.1:18443, upstream: kubernetes.default.svc:443}\nagent:\n  k8s: {apiListenAddr: 127.0.0.1:18444}\n", "agent.k8s.apiListenAddr both set"},
		"bad protocol":          {"listeners:\n  - {protocol: oracle, listen: 127.0.0.1:11521, upstream: db.internal:1521}\n", "unsupported protocol"},
		"missing listen":        {"listeners:\n  - {protocol: http, upstream: https://api.internal}\n", "listen and upstream are required"},
		"dup listen":            {"listeners:\n  - {name: a, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}\n  - {name: b, protocol: http, listen: 127.0.0.1:15432, upstream: https://api.internal, caller_token: {env: CURLIX_TEST_CALLER_TOKEN}}\n", "already used by listeners[0]"},
		"dup policy approver":   {"policy:\n  approver_listen: 127.0.0.1:18091\nlisteners:\n  - {name: a, protocol: http, listen: 127.0.0.1:18091, upstream: https://api.internal, caller_token: {env: CURLIX_TEST_CALLER_TOKEN}}\n", "already used by policy.approver_listen"},
		"dup name":              {"listeners:\n  - {name: a, protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}\n  - {name: a, protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal, caller_token: {env: CURLIX_TEST_CALLER_TOKEN}}\n", "unique name"},
		"db foreign field":      {"listeners:\n  - {protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432, caller_token: {env: CURLIX_TEST_CALLER_TOKEN}}\n", "does not apply to protocol postgres"},
		"http foreign field":    {"listeners:\n  - {protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal, caller_token: {env: CURLIX_TEST_CALLER_TOKEN}, allow_tools: [read_*]}\n", "does not apply to protocol http"},
		"http no caller":        {"listeners:\n  - {protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal}\n", "needs caller_token"},
		"mcp no caller":         {"listeners:\n  - {protocol: mcp, listen: 127.0.0.1:18090, upstream: https://tools.internal/mcp}\n", "needs caller_token"},
		"http bad upstream":     {"listeners:\n  - {protocol: http, listen: 127.0.0.1:18080, upstream: api.internal:80, caller_token: {env: CURLIX_TEST_CALLER_TOKEN}}\n", "must be an http(s) URL"},
		"http cred upstream":    {"listeners:\n  - {protocol: http, listen: 127.0.0.1:18080, upstream: https://user:pass@api.internal, caller_token: {env: CURLIX_TEST_CALLER_TOKEN}}\n", "without embedded credentials"},
		"caller env unset":      {"listeners:\n  - {protocol: http, listen: 127.0.0.1:18080, upstream: https://api.internal, caller_token: {env: CURLIX_TEST_UNSET_CALLER_XYZ}}\n", "caller_token"},
		"upstream env unset":    {"listeners:\n  - {protocol: mcp, listen: 127.0.0.1:18090, upstream: https://tools.internal/mcp, caller_token: {env: CURLIX_TEST_CALLER_TOKEN}, upstream_token: {env: CURLIX_TEST_UNSET_UPSTREAM_XYZ}}\n", "upstream_token"},
		"approver env unset":    {"policy:\n  approver_token: {env: CURLIX_TEST_UNSET_APPROVER_XYZ}\nlisteners:\n  - {protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}\n", "policy.approver_token"},
		"ssh no user":           {sshBase, "needs upstream_user"},
		"ssh no credential":     {sshBase + "    upstream_user: svc\n", "needs upstream_password"},
		"ssh no host key":       {sshBase + "    upstream_user: svc\n    upstream_key_file: /etc/curlix/key\n", "needs upstream_host_key"},
		"ssh no caller":         {sshBase + "    upstream_user: svc\n    upstream_key_file: /etc/curlix/key\n    upstream_host_key: \"ssh-ed25519 AAAA\"\n", "needs caller_password"},
		"ssh gate no approver":  {"policy:\n  hold_at: 50\n" + sshBase + "    upstream_user: svc\n    upstream_key_file: /etc/curlix/key\n    upstream_host_key: \"ssh-ed25519 AAAA\"\n    caller_password: {env: CURLIX_TEST_CALLER_TOKEN}\n", "held SSH commands need"},
		"ssh approver dup":      {"policy:\n  hold_at: 50\n  approver_token: {env: CURLIX_TEST_APPROVER_TOKEN}\n  approver_listen: 127.0.0.1:18091\n" + sshBase + "    upstream_user: svc\n    upstream_key_file: /etc/curlix/key\n    upstream_host_key: \"ssh-ed25519 AAAA\"\n    caller_password: {env: CURLIX_TEST_CALLER_TOKEN}\n    approver_listen: 127.0.0.1:18091\n", "approver_listen"},
		"ssh upstream pw unset": {sshBase + "    upstream_user: svc\n    upstream_password: {env: CURLIX_TEST_UNSET_SSH_XYZ}\n    upstream_host_key: \"ssh-ed25519 AAAA\"\n    caller_password: {env: CURLIX_TEST_CALLER_TOKEN}\n", "upstream_password"},
		"ssh caller pw unset":   {sshBase + "    upstream_user: svc\n    upstream_key_file: /etc/curlix/key\n    upstream_host_key: \"ssh-ed25519 AAAA\"\n    caller_password: {env: CURLIX_TEST_UNSET_SSH_XYZ}\n", "caller_password"},
		"k8s no exchange":       {"listeners:\n  - {protocol: kubernetes, listen: 127.0.0.1:18443, upstream: kubernetes.default.svc:443}\n", "needs credential_exchange_url"},
		"k8s no tls":            {"listeners:\n  - {protocol: kubernetes, listen: 127.0.0.1:18443, upstream: kubernetes.default.svc:443, credential_exchange_url: https://control.internal/exchange}\n", "client_tls_cert_file"},
		"k8s second":            {"listeners:\n  - {name: a, protocol: kubernetes, listen: 127.0.0.1:18443, upstream: kubernetes.default.svc:443, credential_exchange_url: https://control.internal/exchange, client_tls_self_signed: true}\n  - {name: b, protocol: kubernetes, listen: 127.0.0.1:18444, upstream: kubernetes.default.svc:443, credential_exchange_url: https://control.internal/exchange, client_tls_self_signed: true}\n", "only one kubernetes listener"},
		"db seed conflict":      {"listeners:\n  - {protocol: postgres, listen: 127.0.0.1:15432, upstream: db.internal:5432}\nagent:\n  listen: 127.0.0.1:9999\n", "conflicting YAML values"},
		"k8s upstream conflict": {"listeners:\n  - {protocol: kubernetes, listen: 127.0.0.1:18443, upstream: kubernetes.default.svc:443, credential_exchange_url: https://control.internal/exchange, client_tls_self_signed: true}\nagent:\n  k8s: {apiUpstreamAddr: other.default.svc:443}\n", "conflicting YAML values"},
		"k8s set conflict":      {"listeners:\n  - {protocol: kubernetes, listen: 127.0.0.1:18443, upstream: kubernetes.default.svc:443, credential_exchange_url: https://control.internal/exchange, client_tls_self_signed: true}\nenv:\n  CURLIX_AGENT_K8S_API_LISTEN_ADDR: 127.0.0.1:9999\n", "conflicting YAML values"},
	}
	for name, tc := range cases {
		if _, _, _, err := ParseConfigYAML([]byte(tc.doc)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want containing %q", name, err, tc.want)
		}
	}
}
