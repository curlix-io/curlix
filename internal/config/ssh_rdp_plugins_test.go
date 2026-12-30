package config

import (
	"strings"
	"testing"
)

func TestSSHRDPPluginsYAML(t *testing.T) {
	t.Setenv("DEMO_SSH_UPSTREAM_PASSWORD", "upstream-secret-1")
	t.Setenv("DEMO_SSH_CALLER_PASSWORD", "caller-secret-1")
	t.Setenv("DEMO_SSH_APPROVER_TOKEN", "approver-token-0123456789")
	raw := []byte(`
agent:
  plugins:
    - name: safety-rule
      path: /etc/curlix/safetyRule.wasm
      sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      hooks: [safety-rule, mask]
      timeout: 1s
      memoryPages: 512
      maxOutputBytes: 131072
    - name: advisory
      path: /etc/curlix/advisory.wasm
      sha256: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
      enforced: false
  sshListeners:
    - name: bastion
      listen: "127.0.0.1:12222"
      upstream: host.internal:22
      upstreamUser: svc
      upstreamPassword: {env: DEMO_SSH_UPSTREAM_PASSWORD}
      upstreamHostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
      hostKeyFile: /etc/curlix/ssh_host_key
      callers:
        - name: alice
          authorizedKeys: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice"]
        - name: bob
          password: {env: DEMO_SSH_CALLER_PASSWORD}
      blockedPatterns: ['rm\s+-rf']
      holdPatterns: ['systemctl\s+restart']
      analyzer: {holdAt: 30, blockAt: 70}
      approverToken: {env: DEMO_SSH_APPROVER_TOKEN}
      approverListen: "127.0.0.1:18091"
      approvalTtl: 10m
      maxPending: 4
      allowedSubsystems: [sftp]
      allowPortForward: true
      dialTimeout: 5s
      maxSessions: 8
  rdpListeners:
    - name: desktop
      listen: "127.0.0.1:13389"
      upstream: desktop.internal:3389
      allowedUsers: ['^alice$']
      blockedUsers: ['mallory']
      requireNla: true
      handshakeTimeout: 5s
      dialTimeout: 5s
      idleTimeout: 30m
      maxSessionDuration: 8h
      maxSessions: 4
    - name: old
      listen: "127.0.0.1:13390"
      upstream: old.internal:3389
      strict: false
`)
	values, role, _, err := ParseConfigYAML(raw)
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	if role != RoleAgent {
		t.Fatalf("role %q", role)
	}
	ssh, ok := values["CURLIX_AGENT_SSH_LISTENERS"]
	if !ok {
		t.Fatal("ssh listeners not resolved")
	}
	for _, want := range []string{`"name":"bastion"`, "upstream-secret-1", "caller-secret-1",
		"approver-token-0123456789", `"holdAt":30`, `"blockAt":70`,
		`"allowedSubsystems":["sftp"]`, `"allowPortForward":true`, `"maxSessions":8`} {
		if !strings.Contains(ssh.value, want) {
			t.Errorf("ssh JSON missing %s: %s", want, ssh.value)
		}
	}
	rdp, ok := values["CURLIX_AGENT_RDP_LISTENERS"]
	if !ok {
		t.Fatal("rdp listeners not resolved")
	}
	for _, want := range []string{`"requireNla":true`, `"strict":true`, `"strict":false`,
		`"allowedUsers":["^alice$"]`, `"idleTimeout":"30m"`} {
		if !strings.Contains(rdp.value, want) {
			t.Errorf("rdp JSON missing %s: %s", want, rdp.value)
		}
	}
	plugins, ok := values["CURLIX_AGENT_PLUGINS"]
	if !ok {
		t.Fatal("plugins not resolved")
	}
	for _, want := range []string{`"name":"safety-rule"`, `"enforced":true`, `"enforced":false`,
		`"hooks":["safety-rule","mask"]`, `"memoryPages":512`, `"maxOutputBytes":131072`} {
		if !strings.Contains(plugins.value, want) {
			t.Errorf("plugins JSON missing %s: %s", want, plugins.value)
		}
	}
	if !isSecretKey("CURLIX_AGENT_SSH_LISTENERS") {
		t.Error("ssh listener value carries passwords and must be secret")
	}
}

func TestSSHYAMLSecretRefErrors(t *testing.T) {
	for _, raw := range []string{
		"agent:\n  sshListeners:\n    - name: a\n      upstreamPassword: {env: MISSING_SSH_ENV_XYZ}\n",
		"agent:\n  sshListeners:\n    - name: a\n      approverToken: {env: MISSING_SSH_ENV_XYZ}\n",
		"agent:\n  sshListeners:\n    - name: a\n      callers:\n        - name: bob\n          password: {env: MISSING_SSH_ENV_XYZ}\n",
	} {
		if _, _, _, err := ParseConfigYAML([]byte(raw)); err == nil {
			t.Errorf("missing secret ref must error: %s", raw)
		}
	}
}

func TestDoctorSSHRDPPlugins(t *testing.T) {
	covCleanEnv(t)
	for _, item := range []struct{ label, key, ok string }{
		{"ssh listeners", "CURLIX_AGENT_SSH_LISTENERS", `[{"name":"bastion","listen":"127.0.0.1:12222"}]`},
		{"rdp listeners", "CURLIX_AGENT_RDP_LISTENERS", `[{"name":"desktop","listen":"127.0.0.1:13389"}]`},
		{"plugins", "CURLIX_AGENT_PLUGINS", `[{"name":"guard","module":"/etc/curlix/guard.wasm","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]`},
	} {
		t.Setenv(item.key, "not json")
		covCheck(t, Doctor(RoleAgent), item.label, "error")
		t.Setenv(item.key, item.ok)
		covCheck(t, Doctor(RoleAgent), item.label, "ok")
	}
}
