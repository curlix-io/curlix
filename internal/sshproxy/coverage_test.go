package sshproxy

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/curlix-io/curlix/internal/recording"
	"github.com/curlix-io/curlix/internal/wasmplugin"
)

func pluginSet(t *testing.T, enforced bool) *wasmplugin.Set {
	t.Helper()
	out := filepath.Join(t.TempDir(), "fixture.wasm")
	cmd := exec.Command("go", "build", "-o", out, "../wasmplugin/testdata/fixture.go")
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v\n%s", err, b)
	}
	sum, err := wasmplugin.ModuleFileDigest(out)
	if err != nil {
		t.Fatal(err)
	}
	set, err := wasmplugin.LoadSet(context.Background(), []wasmplugin.Config{{
		Name: "fixture", Path: out, SHA256: sum, Enforced: &enforced, Timeout: "5s",
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { set.Close(context.Background()) })
	return set
}

func TestPluginSafetyRuleDecisions(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	// Enforced plugin, no approver: block blocks, hold fails closed,
	// plugin failure blocks, allow passes.
	addr, _ := startProxy(t, cfg, Options{Plugins: pluginSet(t, true)})
	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
	for _, cmd := range []string{"BLOCKME", "HOLDME", "EXIT3"} {
		sess, _ := alice.NewSession()
		if _, err := sess.Output(cmd); err == nil {
			t.Errorf("plugin-governed %q must fail", cmd)
		}
		sess.Close()
	}
	sess, _ := alice.NewSession()
	if out, err := sess.Output("ls"); err != nil || !strings.Contains(string(out), "ran: ls") {
		t.Errorf("plugin allow = %q,%v", out, err)
	}
	sess.Close()
	if up.execCount() != 1 {
		t.Errorf("upstream execs = %v, want only ls", up.execs)
	}

	// Advisory plugin failure allows; advisory block still blocks.
	addr2, _ := startProxy(t, cfg, Options{Plugins: pluginSet(t, false)})
	alice2 := dialClient(t, addr2, "alice", ssh.PublicKeys(signer))
	sess, _ = alice2.NewSession()
	if _, err := sess.Output("EXIT3"); err != nil {
		t.Errorf("advisory plugin failure must allow: %v", err)
	}
	sess.Close()
	sess, _ = alice2.NewSession()
	if _, err := sess.Output("BLOCKME"); err == nil {
		t.Error("advisory plugin block decision must block")
	}
	sess.Close()
}

func TestHoldPatternAndRecordingFailure(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	cfg.HoldPatterns = []string{`restart`}
	cfg.ApproverToken = "approver-token-123456"
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	cfg.ApproverListen = lis.Addr().String()
	lis.Close()
	addr, _ := startProxy(t, cfg, Options{})
	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
	done := make(chan error, 1)
	go func() {
		s, err := alice.NewSession()
		if err != nil {
			done <- err
			return
		}
		defer s.Close()
		_, err = s.Output("systemctl restart app")
		done <- err
	}()
	approveHeld(t, cfg.ApproverListen, cfg.ApproverToken, true)
	if err := <-done; err != nil {
		t.Errorf("hold-pattern approved exec = %v", err)
	}

	// Recording failure on allow path blocks the command.
	dir := filepath.Join(t.TempDir(), "rec")
	store, err := recording.NewStore(recording.Config{Enabled: true, Dir: dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(dir)
	os.WriteFile(dir, []byte("not a dir"), 0o600)
	cfg2, signer2 := baseConfig(t, up)
	addr2, _ := startProxy(t, cfg2, Options{Recorder: store})
	alice2 := dialClient(t, addr2, "alice", ssh.PublicKeys(signer2))
	sess, _ := alice2.NewSession()
	if _, err := sess.Output("ls"); err == nil {
		t.Error("recording failure must block allowed command")
	}
	sess.Close()
}

func TestSessionSetupRequests(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	addr, _ := startProxy(t, cfg, Options{})
	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
	sess, err := alice.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Setenv("FOO", "bar"); err != nil {
		t.Errorf("env = %v", err)
	}
	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Errorf("pty = %v", err)
	}
	if err := sess.WindowChange(40, 120); err != nil {
		t.Errorf("window-change = %v", err)
	}
	if err := sess.Signal(ssh.SIGTERM); err != nil {
		t.Errorf("signal = %v", err)
	}
	out, err := sess.Output("ls")
	if err != nil || !strings.Contains(string(out), "ran: ls") {
		t.Errorf("exec after setup = %q,%v", out, err)
	}
	sess.Close()

	// Raw channel: malformed payloads and double-start refusals.
	ch, reqs, err := alice.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	send := func(typ string, payload []byte) bool {
		ok, err := ch.SendRequest(typ, true, payload)
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		return ok
	}
	if send("pty-req", []byte{0xFF}) {
		t.Error("malformed pty must be refused")
	}
	if send("env", []byte{0xFF}) {
		t.Error("malformed env must be refused")
	}
	if send("exec", []byte{0xFF}) {
		t.Error("malformed exec must be refused")
	}
	if send("subsystem", []byte{0xFF}) {
		t.Error("malformed subsystem must be refused")
	}
	if !send("exec", ssh.Marshal(execPayload{Command: "sleep"})) {
		t.Error("exec must be accepted")
	}
	if send("exec", ssh.Marshal(execPayload{Command: "ls"})) {
		t.Error("second exec must be refused")
	}
	if send("shell", nil) {
		t.Error("shell after exec must be refused")
	}
	if send("subsystem", ssh.Marshal(subsystemPayload{Name: "sftp"})) {
		t.Error("subsystem after exec must be refused")
	}
	ch.CloseWrite()
	// Drain output until upstream closes the channel.
	io.Copy(io.Discard, ch)
	ch.Close()
}

func TestShellDoubleStartAndUpstreamRefusals(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	cfg.AllowedSubsystems = []string{"sftp"}
	addr, _ := startProxy(t, cfg, Options{})
	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
	ch, reqs, err := alice.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	ok, err := ch.SendRequest("shell", true, nil)
	if err != nil || !ok {
		t.Fatalf("shell = %v,%v", ok, err)
	}
	if ok, _ := ch.SendRequest("shell", true, nil); ok {
		t.Error("second shell must be refused")
	}
	ch.Close()
}

func TestParseConfigsHappyAndTimeout(t *testing.T) {
	up := startUpstream(t)
	cfg, _ := baseConfig(t, up)
	cfg.DialTimeout = "3s"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	raw := `[{"name":"a","listen":"127.0.0.1:0","upstream":"` + up.addr + `","upstreamUser":"svc","upstreamPassword":"x","upstreamInsecureSkipVerify":true,"callers":[{"name":"alice","password":"y"}],"dialTimeout":"3s"}]`
	cfgs, err := ParseConfigs(raw)
	if err != nil || len(cfgs) != 1 || cfgs[0].DialTimeout != "3s" {
		t.Errorf("ParseConfigs = %+v,%v", cfgs, err)
	}
}

func TestHostKeyGenerateErrors(t *testing.T) {
	up := startUpstream(t)
	cfg, _ := baseConfig(t, up)
	origGen, origSigner := generateKey, newSignerFromKey
	defer func() { generateKey, newSignerFromKey = origGen, origSigner }()
	generateKey = func(io.Reader) (ed25519.PublicKey, ed25519.PrivateKey, error) {
		return nil, nil, errors.New("entropy boom")
	}
	if _, err := New(cfg, Options{}); err == nil || !strings.Contains(err.Error(), "entropy boom") {
		t.Errorf("generate error = %v", err)
	}
	generateKey = origGen
	newSignerFromKey = func(any) (ssh.Signer, error) { return nil, errors.New("signer boom") }
	if _, err := New(cfg, Options{}); err == nil || !strings.Contains(err.Error(), "signer boom") {
		t.Errorf("signer error = %v", err)
	}
}

func TestApproverListenConflict(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	cfg.HoldPatterns = []string{"restart"}
	cfg.ApproverToken = "approver-token-123456"
	// Occupy the approver port so ServeApprover fails and logs.
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	cfg.ApproverListen = blocker.Addr().String()
	addr, _ := startProxy(t, cfg, Options{})
	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
	sess, _ := alice.NewSession()
	if out, err := sess.Output("ls"); err != nil || !strings.Contains(string(out), "ran: ls") {
		t.Errorf("exec with dead approver API = %q,%v", out, err)
	}
	sess.Close()
	time.Sleep(100 * time.Millisecond)
}

func TestUpstreamRefusals(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*fakeUpstream, *Config)
		act   func(t *testing.T, alice *ssh.Client)
	}{
		{"session channel", func(f *fakeUpstream, c *Config) { f.rejectSession = true },
			func(t *testing.T, alice *ssh.Client) {
				sess, _ := alice.NewSession()
				if _, err := sess.Output("ls"); err == nil {
					t.Error("exec must fail when upstream rejects session")
				}
			}},
		{"exec request", func(f *fakeUpstream, c *Config) { f.rejectExec = true },
			func(t *testing.T, alice *ssh.Client) {
				sess, _ := alice.NewSession()
				if _, err := sess.Output("ls"); err == nil {
					t.Error("exec must fail when upstream rejects exec")
				}
			}},
		{"shell request", func(f *fakeUpstream, c *Config) { f.rejectShell = true },
			func(t *testing.T, alice *ssh.Client) {
				sess, _ := alice.NewSession()
				if err := sess.Shell(); err == nil {
					t.Error("shell must fail when upstream rejects shell")
				}
			}},
		{"subsystem request", func(f *fakeUpstream, c *Config) {
			f.rejectSubsystem = true
			c.AllowedSubsystems = []string{"sftp"}
		}, func(t *testing.T, alice *ssh.Client) {
			sess, _ := alice.NewSession()
			if err := sess.RequestSubsystem("sftp"); err == nil {
				t.Error("subsystem must fail when upstream rejects it")
			}
		}},
		{"forward channel", func(f *fakeUpstream, c *Config) {
			f.rejectForward = true
			c.AllowPortForward = true
		}, func(t *testing.T, alice *ssh.Client) {
			if _, err := alice.Dial("tcp", "127.0.0.1:22"); err == nil {
				t.Error("forward must fail when upstream rejects it")
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			up := startUpstream(t)
			cfg, signer := baseConfig(t, up)
			c.setup(up, &cfg)
			addr, _ := startProxy(t, cfg, Options{})
			alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
			c.act(t, alice)
		})
	}
}

func TestWindowSignalBeforeStartAndShellEmptyLine(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	addr, _ := startProxy(t, cfg, Options{})
	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
	ch, reqs, err := alice.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	// window-change / signal before any upstream channel exists.
	if ok, err := ch.SendRequest("window-change", true, ssh.Marshal(windowChangePayload{Width: 80, Height: 24})); err != nil || !ok {
		t.Errorf("window-change = %v,%v", ok, err)
	}
	if ok, err := ch.SendRequest("signal", true, ssh.Marshal(signalPayload{Signal: "TERM"})); err != nil || !ok {
		t.Errorf("signal = %v,%v", ok, err)
	}
	if ok, err := ch.SendRequest("shell", true, nil); err != nil || !ok {
		t.Fatalf("shell = %v,%v", ok, err)
	}
	// Empty line + Ctrl-C on empty buffer forward verbatim.
	ch.Write([]byte("\r\x03ls\n"))
	time.Sleep(200 * time.Millisecond)
	up.mu.Lock()
	got := string(up.shellIn)
	up.mu.Unlock()
	if !strings.Contains(got, "\r") || !strings.Contains(got, "ls\n") {
		t.Errorf("shell input = %q", got)
	}
	ch.Close()
}

func TestAuthorizeApprovedRecordingFailure(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	cfg.HoldPatterns = []string{"restart"}
	cfg.ApproverToken = "approver-token-123456"
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	cfg.ApproverListen = lis.Addr().String()
	lis.Close()
	dir := filepath.Join(t.TempDir(), "rec")
	store, err := recording.NewStore(recording.Config{Enabled: true, Dir: dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(dir)
	os.WriteFile(dir, []byte("not a dir"), 0o600)
	addr, _ := startProxy(t, cfg, Options{Recorder: store})
	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
	done := make(chan error, 1)
	go func() {
		s, err := alice.NewSession()
		if err != nil {
			done <- err
			return
		}
		defer s.Close()
		_, err = s.Output("systemctl restart app")
		done <- err
	}()
	approveHeld(t, cfg.ApproverListen, cfg.ApproverToken, true)
	if err := <-done; err == nil {
		t.Error("approved command with broken recording must fail closed")
	}
	if up.execCount() != 0 {
		t.Errorf("command reached upstream despite recording failure: %v", up.execs)
	}
}

type fakeNewChannel struct{}

func (fakeNewChannel) Accept() (ssh.Channel, <-chan *ssh.Request, error) {
	return nil, nil, errors.New("accept boom")
}
func (fakeNewChannel) Reject(ssh.RejectionReason, string) error { return nil }
func (fakeNewChannel) ChannelType() string                      { return "session" }
func (fakeNewChannel) ExtraData() []byte                        { return nil }

func TestAcceptErrors(t *testing.T) {
	up := startUpstream(t)
	cfg, _ := baseConfig(t, up)
	srv, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	// Upstream client for handleForward: dial the fake upstream.
	upClient, err := ssh.Dial("tcp", up.addr, &ssh.ClientConfig{
		User: "svc", Auth: []ssh.AuthMethod{ssh.Password("upstream-secret")},
		HostKeyCallback: ssh.FixedHostKey(up.hostPub), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer upClient.Close()
	srv.handleSession(context.Background(), "s", "alice", upClient, fakeNewChannel{})
	srv.handleForward("s", "alice", upClient, fakeNewChannel{})
}

func TestExecStdinAndWindowSignalAfterStart(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	addr, _ := startProxy(t, cfg, Options{})
	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
	// Exec stdin pump (non-shell write path).
	sess, _ := alice.NewSession()
	stdin, _ := sess.StdinPipe()
	done := make(chan error, 1)
	go func() {
		_, err := sess.Output("sleep")
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	stdin.Write([]byte("input-data"))
	stdin.Close()
	if err := <-done; err != nil {
		t.Errorf("sleep exec = %v", err)
	}
	sess.Close()
	// window-change / signal after shell start (upstream exists).
	ch, reqs, err := alice.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	if ok, err := ch.SendRequest("shell", true, nil); err != nil || !ok {
		t.Fatalf("shell = %v,%v", ok, err)
	}
	if ok, err := ch.SendRequest("window-change", true, ssh.Marshal(windowChangePayload{Width: 100, Height: 40})); err != nil || !ok {
		t.Errorf("window-change after start = %v,%v", ok, err)
	}
	if ok, err := ch.SendRequest("signal", true, ssh.Marshal(signalPayload{Signal: "INT"})); err != nil || !ok {
		t.Errorf("signal after start = %v,%v", ok, err)
	}
	ch.Close()
}

func TestShellSubsystemUpstreamSessionRefused(t *testing.T) {
	for _, act := range []string{"shell", "subsystem"} {
		up := startUpstream(t)
		up.rejectSession = true
		cfg, signer := baseConfig(t, up)
		cfg.AllowedSubsystems = []string{"sftp"}
		addr, _ := startProxy(t, cfg, Options{})
		alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
		sess, _ := alice.NewSession()
		var err error
		if act == "shell" {
			err = sess.Shell()
		} else {
			err = sess.RequestSubsystem("sftp")
		}
		if err == nil {
			t.Errorf("%s must fail when upstream refuses session", act)
		}
		sess.Close()
	}
}
