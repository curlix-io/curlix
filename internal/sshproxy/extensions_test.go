package sshproxy

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/curlix-io/curlix/internal/identity"
	"github.com/curlix-io/curlix/internal/listeneropts"
	"github.com/curlix-io/curlix/internal/safetyrules"
)

func TestSSHCommandRulesDenyObserveLabels(t *testing.T) {
	up := startUpstream(t)
	cfg, _ := baseConfig(t, up)
	cfg.Labels = map[string]string{"env": "prod"}
	cfg.RulePolicy = safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "no-sudo", Type: safetyrules.TypeSSHCommand, Command: "sudo *"},
		{Name: "prod-meta", Type: safetyrules.TypeMetadata, Key: "env", Value: "staging"},
	}}
	var audit bytes.Buffer
	srv, err := New(cfg, Options{Audit: slog.New(slog.NewJSONHandler(&audit, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.authorize(context.Background(), "s1", "alice", "sudo reboot"); err == nil {
		t.Fatal("ssh_command deny must block")
	}
	if strings.Contains(audit.String(), "sudo reboot") {
		t.Fatal("audit leaks command")
	}
	if !strings.Contains(audit.String(), `"env":"prod"`) {
		t.Fatalf("audit labels: %s", audit.String())
	}
	if err := srv.authorize(context.Background(), "s1", "alice", "ls"); err != nil {
		t.Fatalf("allow: %v", err)
	}
	// Observe forwards.
	cfg.RulePolicy.Mode = safetyrules.ModeObserve
	srv, err = New(cfg, Options{Audit: slog.New(slog.NewJSONHandler(&audit, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.authorize(context.Background(), "s1", "alice", "sudo reboot"); err != nil {
		t.Fatalf("observe forwards: %v", err)
	}
	if !strings.Contains(audit.String(), "would_deny") {
		t.Fatalf("observe audit: %s", audit.String())
	}
}

func TestSSHCommandRuleHoldNeedsApprover(t *testing.T) {
	up := startUpstream(t)
	cfg, _ := baseConfig(t, up)
	cfg.PolicyOverride = &safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "hold-sudo", Type: safetyrules.TypeSSHCommand, Command: "sudo *", Action: safetyrules.ActionHold},
	}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("hold rule without approver must fail validation")
	}
	cfg.ApproverToken = "approver-token-123456"
	cfg.ApproverListen = "127.0.0.1:0"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSSHCredentialPoolDial(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	cfg.UpstreamUser, cfg.UpstreamPassword = "", ""
	cfg.CredentialPool = &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
		{Name: "a", Username: "svc", Password: "upstream-secret"},
		{Name: "b", Username: "svc", Password: "upstream-secret"},
	}}
	srv, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := startProxy(t, cfg, Options{})
	_ = srv
	for i := 0; i < 2; i++ {
		client := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
		sess, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		out, err := sess.Output("ls")
		if err != nil || !strings.Contains(string(out), "ran: ls") {
			t.Fatalf("pool exec %d = %q %v", i, out, err)
		}
		sess.Close()
		client.Close()
	}
}

func TestSSHExtensionValidation(t *testing.T) {
	up := startUpstream(t)
	cfg, _ := baseConfig(t, up)
	cfg.GoogleIdentity = &identity.GoogleConfig{Audience: "x"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("google on ssh")
	}
	cfg, _ = baseConfig(t, up)
	cfg.MaskOverride = &listeneropts.MaskOverride{Entities: []string{"EMAIL_ADDRESS"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("mask override on ssh")
	}
	cfg, _ = baseConfig(t, up)
	cfg.CredentialPool = &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
		{Name: "a", Username: "svc", Password: "x"}, {Name: "b", Username: "svc", Password: "y"}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("pool + upstream user/password")
	}
	cfg.UpstreamUser, cfg.UpstreamPassword = "", ""
	cfg.CredentialPool.Credentials[0].Username = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("pool credential without username")
	}
}

func TestSSHLooseningAndHoldWithoutGate(t *testing.T) {
	up := startUpstream(t)
	cfg, _ := baseConfig(t, up)
	cfg.RulePolicy = safetyrules.Policy{Rules: []safetyrules.Rule{
		{Name: "g", Type: safetyrules.TypeSSHCommand, Command: "sudo *"}}}
	cfg.PolicyOverride = &safetyrules.Policy{Mode: safetyrules.ModeObserve, Rules: []safetyrules.Rule{
		{Name: "o", Type: safetyrules.TypeSSHCommand, Command: "ls"}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("loosening override")
	}
	cfg, _ = baseConfig(t, up)
	cfg.HoldPatterns = []string{"sudo"}
	cfg.ApproverToken = "approver-token-123456"
	cfg.ApproverListen = "127.0.0.1:0"
	srv, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv.gate = nil // defensive: hold with no gate fails closed
	if err := srv.authorize(context.Background(), "s1", "alice", "sudo reboot"); err == nil {
		t.Fatal("hold without gate must fail closed")
	}
}

func TestSSHCredentialPoolExhaustionAndDialFailure(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	cfg.UpstreamUser, cfg.UpstreamPassword = "", ""
	cfg.CredentialPool = &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
		{Name: "a", Username: "svc", Password: "upstream-secret"},
		{Name: "b", Username: "svc", Password: "upstream-secret"}}}
	srv, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv.keySigner = signer // pool password + upstream key both offered
	srv.pool.MarkFailure("a")
	srv.pool.MarkFailure("b")
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx, lis)
	client := dialClient(t, lis.Addr().String(), "alice", ssh.PublicKeys(signer))
	if _, err := client.NewSession(); err == nil {
		t.Fatal("pool exhaustion must refuse the session")
	}
	client.Close()
	// Dial failure marks the pool credential.
	cfg.Upstream = "127.0.0.1:1"
	srv, err = New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv.keySigner = signer
	lis, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ctx, lis)
	client = dialClient(t, lis.Addr().String(), "alice", ssh.PublicKeys(signer))
	if _, err := client.NewSession(); err == nil {
		t.Fatal("dial failure must refuse the session")
	}
	client.Close()
	if srv.pool.Stats()["a"][1] != 1 {
		t.Fatalf("pool stats after dial failure: %v", srv.pool.Stats())
	}
}

// Invalid pool and listener options fail Validate.
func TestSSHPoolAndOptionsValidateErrors(t *testing.T) {
	up := startUpstream(t)
	cfg, _ := baseConfig(t, up)
	cfg.UpstreamUser, cfg.UpstreamPassword = "", ""
	cfg.CredentialPool = &listeneropts.PoolConfig{Credentials: []listeneropts.PoolCredential{
		{Name: "a", Username: "svc", Password: "x"}}} // pool needs two
	if err := cfg.Validate(); err == nil {
		t.Fatal("single-credential pool accepted")
	}
	cfg, _ = baseConfig(t, up)
	zero := 0
	cfg.Options.MaxConns = &zero
	if err := cfg.Validate(); err == nil {
		t.Fatal("max_conns 0 accepted")
	}
}
