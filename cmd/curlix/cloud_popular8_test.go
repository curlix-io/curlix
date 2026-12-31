package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func popular8Roles() []map[string]any {
	mk := func(id, name, driver string, extra map[string]any) map[string]any {
		conn := map[string]any{"driver": driver}
		for k, v := range extra {
			conn[k] = v
		}
		return map[string]any{"id": id, "name": name, "decision": "allow",
			"credential_mode": "static", "connection_ref": conn}
	}
	return []map[string]any{
		mk("33333333-3333-4333-8333-333333333333", "orders-mongo", "mongodb", map[string]any{"database_name": "orders"}),
		mk("44444444-4444-4444-8444-444444444444", "prod-cluster", "kubernetes", map[string]any{"cluster_ref": "prod-cluster"}),
		mk("55555555-5555-4555-8555-555555555555", "my-mcp-tools", "mcp", nil),
		mk("66666666-6666-4666-8666-666666666666", "my-sqlserver", "mssql", nil),
		mk("77777777-7777-4777-8777-777777777777", "my-ssh-host", "ssh", nil),
		mk("88888888-8888-4888-8888-888888888888", "my-http-api", "https", nil),
		mk("99999999-9999-4999-8999-999999999999", "my-aws", "aws_cli",
			map[string]any{"aws_account_id": "123456789012", "region": "us-east-1"}),
	}
}

func TestNormalizeCloudDriverAliases(t *testing.T) {
	for raw, want := range map[string]string{
		"postgresql": "postgres", "mariadb": "mysql", "mongodb": "mongo",
		"mssql": "sqlserver", "sql-server": "sqlserver", "k8s": "kubernetes",
		"https": "http", "aws_cli": "aws", " Postgres ": "postgres",
	} {
		if got := normalizeCloudDriver(raw); got != want {
			t.Errorf("normalizeCloudDriver(%q)=%q want %q", raw, got, want)
		}
	}
}

func TestCloudConnectKubernetesWritesKubeconfig(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/data/access/resource-roles", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"resource_roles": popular8Roles()})
	})
	mux.HandleFunc("POST /api/v1/data/studio/connections/44444444-4444-4444-8444-444444444444/k8s-proxy-session",
		func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"session_token":"k8s-tok","cluster_ref":"prod-cluster",`+
				`"listener_host":"gw.example.com","listener_port":16443,`+
				`"listener_ca_pem":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",`+
				`"expires_at":"2030-01-01T00:00:00Z"}`)
		})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	out, _ := cloudTestEnv(t, server.URL)
	saveTestSession(t, server.URL)
	if code := runCloudConnect([]string{"prod-cluster", "--open"}); code != 0 {
		t.Fatalf("k8s connect exit %d out=%s", code, out.String())
	}
	for _, want := range []string{"kubeconfig for prod-cluster", "kubectl --kubeconfig", "get pods", "real pinning"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("k8s output missing %q: %s", want, out.String())
		}
	}
	path := filepath.Join(cloudConfigDir(), "kubeconfigs", "prod-cluster.yaml")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("kubeconfig perms %v want 0600", info.Mode().Perm())
	}
	body, _ := os.ReadFile(path)
	for _, want := range []string{"server: https://gw.example.com:16443", "certificate-authority-data:", "token: k8s-tok"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("kubeconfig missing %q:\n%s", want, body)
		}
	}
}

func TestCloudConnectMCPPrintsOAuthEndpoint(t *testing.T) {
	server := newCloudTestServer(t)
	server.roles = popular8Roles()
	out, _ := cloudTestEnv(t, server.URL)
	saveTestSession(t, server.URL)
	if code := runCloudConnect([]string{"my-mcp-tools"}); code != 0 {
		t.Fatalf("mcp connect exit %d out=%s", code, out.String())
	}
	for _, want := range []string{"/api/v1/mcp", "claude mcp add --transport http curlix", "OAuth"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("mcp output missing %q: %s", want, out.String())
		}
	}
}

func TestCloudConnectSidecarOnlyAndAWSFailClosed(t *testing.T) {
	server := newCloudTestServer(t)
	server.roles = popular8Roles()
	_, errBuf := cloudTestEnv(t, server.URL)
	saveTestSession(t, server.URL)
	for name, want := range map[string]string{
		"my-sqlserver": "protocol: mssql",
		"my-ssh-host":  "protocol: ssh",
		"my-http-api":  "protocol: http",
		"my-aws":       "does not vend AWS CLI credentials",
	} {
		errBuf.Reset()
		if code := runCloudConnect([]string{name}); code == 0 {
			t.Fatalf("%s: expected fail-closed, stderr=%s", name, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), want) || !strings.Contains(errBuf.String(), "Setup needed") {
			t.Fatalf("%s stderr missing %q/Setup needed: %s", name, want, errBuf.String())
		}
	}
	for _, req := range server.requests {
		if strings.Contains(req, "proxy-session") || strings.Contains(req, "credentials") {
			t.Fatalf("fail-closed kinds must not mint: %s", req)
		}
	}
}

func TestKubeconfigSlugAndProxyStrings(t *testing.T) {
	if got := kubeconfigSlug("prod cluster/1"); got != "prod_cluster_1" {
		t.Fatalf("slug %q", got)
	}
	if got := proxyConnectionString("sqlserver", "h", 11433, "db", "u", "t"); !strings.HasPrefix(got, "sqlserver://u:t@h:11433/db") {
		t.Fatalf("sqlserver uri %q", got)
	}
	path := filepath.Join(t.TempDir(), "kc.yaml")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}
