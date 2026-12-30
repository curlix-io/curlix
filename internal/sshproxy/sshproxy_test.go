package sshproxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/curlix-io/curlix/internal/recording"
)

// fakeUpstream is a minimal SSH server recording what reached it.
type fakeUpstream struct {
	addr     string
	hostPub  ssh.PublicKey
	mu       sync.Mutex
	execs    []string
	shellIn  []byte
	subsys   []string
	forwards int
	// Refusal modes for proxy error-path tests.
	rejectSession   bool
	rejectForward   bool
	rejectExec      bool
	rejectShell     bool
	rejectSubsystem bool
}

type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (f *fakeUpstream) execCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.execs)
}

func startUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUpstream{hostPub: signer.PublicKey()}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if m.User() == "svc" && string(p) == "upstream-secret" {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}
	cfg.AddHostKey(signer)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lis.Close() })
	f.addr = lis.Addr().String()
	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			go f.handle(conn, cfg)
		}
	}()
	return f
}

func (f *fakeUpstream) handle(nConn net.Conn, cfg *ssh.ServerConfig) {
	sconn, chans, reqs, err := ssh.NewServerConn(nConn, cfg)
	if err != nil {
		nConn.Close()
		return
	}
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)
	for chReq := range chans {
		switch chReq.ChannelType() {
		case "session":
			if f.rejectSession {
				chReq.Reject(ssh.Prohibited, "no sessions")
				continue
			}
			ch, reqs, err := chReq.Accept()
			if err != nil {
				continue
			}
			go f.session(ch, reqs)
		case "direct-tcpip":
			if f.rejectForward {
				chReq.Reject(ssh.Prohibited, "no forwarding")
				continue
			}
			f.mu.Lock()
			f.forwards++
			f.mu.Unlock()
			ch, reqs, err := chReq.Accept()
			if err != nil {
				continue
			}
			go ssh.DiscardRequests(reqs)
			go func() {
				io.Copy(ch, ch) // echo
				ch.Close()
			}()
		default:
			chReq.Reject(ssh.UnknownChannelType, "no")
		}
	}
}

func (f *fakeUpstream) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for r := range reqs {
		switch r.Type {
		case "exec":
			if f.rejectExec {
				r.Reply(false, nil)
				continue
			}
			var p execPayload
			ssh.Unmarshal(r.Payload, &p)
			f.mu.Lock()
			f.execs = append(f.execs, p.Command)
			f.mu.Unlock()
			r.Reply(true, nil)
			if p.Command == "sleep" {
				io.Copy(io.Discard, ch) // until stdin EOF
			}
			ch.SendRequest("keepalive@openssh.com", true, nil)
			fmt.Fprintf(ch, "ran: %s\n", p.Command)
			ch.SendRequest("exit-status", false, ssh.Marshal(exitStatusPayload{Status: 0}))
			return
		case "shell":
			if f.rejectShell {
				r.Reply(false, nil)
				continue
			}
			r.Reply(true, nil)
			go func() {
				buf := make([]byte, 1024)
				for {
					n, err := ch.Read(buf)
					if n > 0 {
						f.mu.Lock()
						f.shellIn = append(f.shellIn, buf[:n]...)
						f.mu.Unlock()
						ch.Write(buf[:n]) // echo like a shell
					}
					if err != nil {
						return
					}
				}
			}()
		case "subsystem":
			if f.rejectSubsystem {
				r.Reply(false, nil)
				continue
			}
			var p subsystemPayload
			ssh.Unmarshal(r.Payload, &p)
			f.mu.Lock()
			f.subsys = append(f.subsys, p.Name)
			f.mu.Unlock()
			r.Reply(true, nil)
			fmt.Fprintf(ch, "subsystem %s\n", p.Name)
			ch.SendRequest("exit-status", false, ssh.Marshal(exitStatusPayload{Status: 0}))
			return
		default:
			if r.WantReply {
				r.Reply(true, nil)
			}
		}
	}
}

func callerKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer, string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
}

func baseConfig(t *testing.T, up *fakeUpstream) (Config, ssh.Signer) {
	t.Helper()
	signer, pubLine := callerKey(t)
	cfg := Config{
		Name: "test", Listen: "127.0.0.1:0", Upstream: up.addr,
		UpstreamUser: "svc", UpstreamPassword: "upstream-secret",
		UpstreamHostKey: string(ssh.MarshalAuthorizedKey(up.hostPub)),
		Callers: []Caller{
			{Name: "alice", AuthorizedKeys: []string{pubLine}},
			{Name: "bob", Password: "bob-secret"},
		},
	}
	return cfg, signer
}

func startProxy(t *testing.T, cfg Config, opts Options) (string, context.CancelFunc) {
	t.Helper()
	srv, err := New(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go srv.Serve(ctx, lis)
	t.Cleanup(cancel)
	return lis.Addr().String(), cancel
}

func dialClient(t *testing.T, addr, user string, auth ssh.AuthMethod) *ssh.Client {
	t.Helper()
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

func TestExecAllowBlockAndAuth(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	cfg.BlockedPatterns = []string{`rm\s+-rf`}
	cfg.BlockAt = 90 // reverse shell (80) + pipe... use pattern below instead
	addr, _ := startProxy(t, cfg, Options{})

	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
	sess, err := alice.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.Output("ls -la")
	if err != nil || !strings.Contains(string(out), "ran: ls -la") {
		t.Errorf("allowed exec = %q,%v", out, err)
	}
	sess.Close()

	// Blocked pattern: never reaches upstream.
	sess, _ = alice.NewSession()
	out, err = sess.Output("rm -rf /srv")
	if err == nil {
		t.Errorf("blocked exec must fail, out=%q", out)
	}
	sess.Close()
	if up.execCount() != 1 {
		t.Errorf("upstream execs = %v, want only ls", up.execs)
	}

	// Password caller works; wrong password and wrong user fail.
	bob := dialClient(t, addr, "bob", ssh.Password("bob-secret"))
	sess, _ = bob.NewSession()
	if out, err := sess.Output("whoami"); err != nil || !strings.Contains(string(out), "whoami") {
		t.Errorf("bob exec = %q,%v", out, err)
	}
	sess.Close()
	if _, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: "bob", Auth: []ssh.AuthMethod{ssh.Password("wrong")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	}); err == nil {
		t.Error("wrong password must fail")
	}
	if _, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: "mallory", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	}); err == nil {
		t.Error("key for wrong user must fail")
	}
}

func TestExecAnalyzerBlockAndHold(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	cfg.BlockAt = 60
	cfg.HoldAt = 30
	cfg.ApproverToken = "approver-token-123456"
	cfg.ApproverListen = "127.0.0.1:0"
	// Approver listen on :0 is unusable for tests; grab a free port.
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	cfg.ApproverListen = lis.Addr().String()
	lis.Close()
	addr, _ := startProxy(t, cfg, Options{})
	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))

	// shutdown scores 60 -> block.
	sess, _ := alice.NewSession()
	if _, err := sess.Output("shutdown -h now"); err == nil {
		t.Error("analyzer-blocked exec must fail")
	}
	sess.Close()
	if up.execCount() != 0 {
		t.Fatalf("blocked command reached upstream: %v", up.execs)
	}

	// sudo scores 45 -> hold; approve via gate API.
	done := make(chan error, 1)
	go func() {
		s, err := alice.NewSession()
		if err != nil {
			done <- err
			return
		}
		defer s.Close()
		_, err = s.Output("sudo systemctl restart app")
		done <- err
	}()
	approveHeld(t, cfg.ApproverListen, cfg.ApproverToken, true)
	if err := <-done; err != nil {
		t.Errorf("approved exec = %v", err)
	}
	if up.execCount() != 1 {
		t.Errorf("approved command must reach upstream once: %v", up.execs)
	}

	// Hold then reject.
	go func() {
		s, err := alice.NewSession()
		if err != nil {
			done <- err
			return
		}
		defer s.Close()
		_, err = s.Output("sudo systemctl restart db")
		done <- err
	}()
	approveHeld(t, cfg.ApproverListen, cfg.ApproverToken, false)
	if err := <-done; err == nil {
		t.Error("rejected exec must fail")
	}
	if up.execCount() != 1 {
		t.Errorf("rejected command reached upstream: %v", up.execs)
	}
}

// approveHeld polls the gate approver API and approves/rejects the
// first pending request. The gate API shape is shared with the
// statement gate; discover it via GET /pending.
func approveHeld(t *testing.T, listen, token string, approve bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		id, ok := pendingID(listen, token)
		if ok {
			action := "reject"
			if approve {
				action = "approve"
			}
			if err := decidePending(listen, token, id, action); err != nil {
				t.Fatal(err)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no held request appeared")
}

func TestShellSafetyRule(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	cfg.BlockedPatterns = []string{`rm\s+-rf`}
	addr, _ := startProxy(t, cfg, Options{})
	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
	sess, err := alice.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	stdin, _ := sess.StdinPipe()
	_, _ = sess.StdoutPipe()
	if err := sess.Shell(); err != nil {
		t.Fatal(err)
	}
	// Allowed line forwards including Enter.
	fmt.Fprint(stdin, "ls\r")
	// Blocked line: Enter withheld, Ctrl-C sent instead.
	fmt.Fprint(stdin, "rm -rf /srv\r")
	// Backspace editing + Ctrl-C clear, then a clean line.
	fmt.Fprint(stdin, "lsx\x7f\r")
	fmt.Fprint(stdin, "partial\x03ls\r")
	time.Sleep(300 * time.Millisecond)
	up.mu.Lock()
	got := string(up.shellIn)
	up.mu.Unlock()
	if !strings.Contains(got, "ls\r") {
		t.Errorf("allowed shell line not forwarded: %q", got)
	}
	if strings.Contains(got, "rm -rf /srv\r") {
		t.Errorf("blocked shell line Enter reached upstream: %q", got)
	}
	if !strings.Contains(got, "\x03") {
		t.Errorf("blocked line must be interrupted with Ctrl-C: %q", got)
	}
}

func TestSubsystemAndForwardPolicy(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	addr, _ := startProxy(t, cfg, Options{})
	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))

	// Subsystem denied by default.
	sess, _ := alice.NewSession()
	if err := sess.RequestSubsystem("sftp"); err == nil {
		t.Error("sftp must be denied by default")
	}
	sess.Close()
	// Port forward denied by default.
	if _, err := alice.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Error("direct-tcpip must be denied by default")
	}
	// Unknown channel denied.
	if _, _, err := alice.OpenChannel("x11", nil); err == nil {
		t.Error("x11 channel must be denied")
	}
	// Agent forwarding request denied.
	sess, _ = alice.NewSession()
	ok, err := sess.SendRequest("auth-agent-req@openssh.com", true, nil)
	if err != nil || ok {
		t.Errorf("agent forwarding ok=%v err=%v, want denied", ok, err)
	}
	sess.Close()

	// Allowed subsystem + forwarding.
	cfg2, signer2 := baseConfig(t, up)
	cfg2.AllowedSubsystems = []string{"sftp"}
	cfg2.AllowPortForward = true
	addr2, _ := startProxy(t, cfg2, Options{})
	alice2 := dialClient(t, addr2, "alice", ssh.PublicKeys(signer2))
	sess, _ = alice2.NewSession()
	if err := sess.RequestSubsystem("sftp"); err != nil {
		t.Errorf("allowed sftp = %v", err)
	}
	sess.Close()
	conn, err := alice2.Dial("tcp", "127.0.0.1:22")
	if err != nil {
		t.Fatalf("allowed forward = %v", err)
	}
	conn.Write([]byte("ping"))
	buf := make([]byte, 4)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Errorf("forward echo = %q,%v", buf, err)
	}
	conn.Close()
}

func TestRecordingAndAudit(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	cfg.BlockedPatterns = []string{`rm\s+-rf`}
	dir := t.TempDir()
	store, err := recording.NewStore(recording.Config{Enabled: true, Dir: dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	auditBuf := &syncBuffer{}
	audit := slog.New(slog.NewJSONHandler(auditBuf, nil))
	addr, _ := startProxy(t, cfg, Options{Recorder: store, Audit: audit})
	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
	sess, _ := alice.NewSession()
	sess.Output("ls")
	sess.Close()
	sess, _ = alice.NewSession()
	sess.Output("rm -rf /secret-path")
	sess.Close()
	alice.Close()
	time.Sleep(200 * time.Millisecond)

	sessions, err := store.List()
	if err != nil || len(sessions) != 1 {
		t.Fatalf("sessions = %+v,%v", sessions, err)
	}
	events, err := store.Replay(sessions[0].SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Verify(sessions[0].SessionID); err != nil {
		t.Fatal(err)
	}
	decisions := map[string]bool{}
	for _, e := range events {
		decisions[e.Decision] = true
		if strings.Contains(e.Summary, "secret-path") || strings.Contains(e.Summary, "rm -rf") {
			t.Errorf("recording leaked command text: %+v", e)
		}
	}
	if !decisions["allow"] || !decisions["block"] {
		t.Errorf("decisions = %v events=%+v", decisions, events)
	}
	if strings.Contains(auditBuf.String(), "secret-path") {
		t.Error("audit leaked command text")
	}
	if !strings.Contains(auditBuf.String(), "command_hash") {
		t.Error("audit must carry command hash")
	}
}

func TestConfigValidateAndParse(t *testing.T) {
	up := startUpstream(t)
	good, _ := baseConfig(t, up)
	bads := []func(*Config){
		func(c *Config) { c.Name = "" },
		func(c *Config) { c.Listen = "" },
		func(c *Config) { c.Upstream = "" },
		func(c *Config) { c.UpstreamUser = "" },
		func(c *Config) { c.UpstreamPassword = "" },
		func(c *Config) { c.UpstreamHostKey = "" },
		func(c *Config) { c.Callers = nil },
		func(c *Config) { c.Callers[0].Name = "" },
		func(c *Config) { c.Callers[1].Name = "alice" },
		func(c *Config) { c.Callers[1].Password = "" },
		func(c *Config) { c.Callers[0].AuthorizedKeys = []string{"not a key"} },
		func(c *Config) { c.BlockedPatterns = []string{"["} },
		func(c *Config) { c.HoldPatterns = []string{"["} },
		func(c *Config) { c.HoldAt, c.BlockAt = 50, 50 },
		func(c *Config) { c.HoldPatterns = []string{"sudo"} }, // hold without approver
		func(c *Config) { c.DialTimeout = "soon" },
		func(c *Config) { c.DialTimeout = "-1s" },
		func(c *Config) { c.MaxSessions = -1 },
	}
	for i, mutate := range bads {
		cfg := good
		cfg.Callers = append([]Caller{}, good.Callers...)
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("bad[%d] Validate = nil", i)
		}
	}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfgs, err := ParseConfigs(""); err != nil || cfgs != nil {
		t.Errorf("empty = %v,%v", cfgs, err)
	}
	if _, err := ParseConfigs(`{`); err == nil {
		t.Error("malformed must error")
	}
	if _, err := ParseConfigs(`[{"name":"a","bogus":1}]`); err == nil {
		t.Error("unknown field must error")
	}
	if _, err := ParseConfigs(`[{"name":"a"}]`); err == nil {
		t.Error("invalid entry must error")
	}
	// Both entries are otherwise valid (host:port listen/upstream)
	// so per-listener validation passes and the duplicate-name
	// check is what fails.
	dup := `[{"name":"a","listen":"127.0.0.1:2222","upstream":"127.0.0.1:22","upstreamUser":"u","upstreamPassword":"p","upstreamHostKey":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl","callers":[{"name":"c","password":"x"}]},{"name":"a","listen":"127.0.0.1:2223","upstream":"127.0.0.1:22","upstreamUser":"u","upstreamPassword":"p","upstreamHostKey":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl","callers":[{"name":"c","password":"x"}]}]`
	if _, err := ParseConfigs(dup); err == nil ||
		!strings.Contains(err.Error(), `ssh listener name "a" is duplicated`) {
		t.Errorf("duplicate names must error as duplicated, got %v", err)
	}
}

func TestNewErrorsAndKeys(t *testing.T) {
	up := startUpstream(t)
	cfg, _ := baseConfig(t, up)
	// Bad upstream host key line.
	bad := cfg
	bad.UpstreamHostKey = "ssh-ed25519 not-base64!!"
	if _, err := New(bad, Options{}); err == nil {
		t.Error("bad host key must error")
	}
	// Missing host key file / upstream key file.
	bad = cfg
	bad.HostKeyFile = filepath.Join(t.TempDir(), "missing")
	if _, err := New(bad, Options{}); err == nil {
		t.Error("missing host key file must error")
	}
	bad = cfg
	bad.UpstreamKeyFile = filepath.Join(t.TempDir(), "missing")
	bad.UpstreamPassword = ""
	if _, err := New(bad, Options{}); err == nil {
		t.Error("missing upstream key file must error")
	}
	// Garbage key files.
	garbage := filepath.Join(t.TempDir(), "key")
	os.WriteFile(garbage, []byte("garbage"), 0o600)
	bad = cfg
	bad.HostKeyFile = garbage
	if _, err := New(bad, Options{}); err == nil {
		t.Error("garbage host key must error")
	}
	bad = cfg
	bad.UpstreamKeyFile = garbage
	bad.UpstreamPassword = ""
	if _, err := New(bad, Options{}); err == nil {
		t.Error("garbage upstream key must error")
	}
	// Real key files + insecure skip verify (local dev path).
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pemBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "id")
	os.WriteFile(keyFile, pem.EncodeToMemory(pemBlock), 0o600)
	ok := cfg
	ok.HostKeyFile = keyFile
	ok.UpstreamKeyFile = keyFile
	ok.UpstreamPassword = ""
	ok.UpstreamHostKey = ""
	ok.UpstreamInsecureSkipVerify = true
	if _, err := New(ok, Options{}); err != nil {
		t.Errorf("key files + insecure = %v", err)
	}
	// Invalid config to New.
	if _, err := New(Config{}, Options{}); err == nil {
		t.Error("New invalid must error")
	}
}

func TestUpstreamDownAndHandshakeFail(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	cfg.Upstream = "127.0.0.1:1"
	addr, _ := startProxy(t, cfg, Options{})
	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
	if _, err := alice.NewSession(); err == nil {
		// Session may open then die; exec must fail either way.
		sess, _ := alice.NewSession()
		if sess != nil {
			if _, err := sess.Output("ls"); err == nil {
				t.Error("exec with dead upstream must fail")
			}
		}
	}
	// Raw garbage handshake.
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte("not ssh at all\r\n"))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	conn.Read(buf) // server banner or close; either is fine
	conn.Close()
}

func TestRunAllAndListenError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- RunAll(ctx, nil, Options{}) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := RunAll(context.Background(), []Config{{Name: "x"}}, Options{}); err == nil {
		t.Error("RunAll invalid must error")
	}
	orig := netListen
	defer func() { netListen = orig }()
	netListen = func(string, string) (net.Listener, error) { return nil, errors.New("bind boom") }
	up := startUpstream(t)
	cfg, _ := baseConfig(t, up)
	srv, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "bind boom") {
		t.Errorf("Run = %v", err)
	}
	netListen = orig
	// Accept error path.
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(context.Background(), lis) }()
	lis.Close()
	if err := <-serveDone; err == nil || !strings.Contains(err.Error(), "accept") {
		t.Errorf("Serve = %v", err)
	}
	// RunAll happy path + cancel.
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- RunAll(ctx2, []Config{cfg}, Options{}) }()
	time.Sleep(100 * time.Millisecond)
	cancel2()
	select {
	case err := <-done2:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RunAll did not stop")
	}
}

func TestCapacity(t *testing.T) {
	up := startUpstream(t)
	cfg, signer := baseConfig(t, up)
	cfg.MaxSessions = 1
	addr, _ := startProxy(t, cfg, Options{})
	first := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
	_ = first
	// Second connection refused at TCP accept level.
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := conn.Read(make([]byte, 32)); n != 0 || err == nil {
		t.Errorf("capacity read n=%d err=%v, want refused", n, err)
	}
}

// startMultiKeyUpstream is startUpstream with several host keys, the
// OpenSSH default shape: negotiation, not the pinned key, decides
// which key type is presented unless the client restricts it.
func startMultiKeyUpstream(t *testing.T, signers ...ssh.Signer) *fakeUpstream {
	t.Helper()
	f := &fakeUpstream{hostPub: signers[0].PublicKey()}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if m.User() == "svc" && string(p) == "upstream-secret" {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}
	for _, signer := range signers {
		cfg.AddHostKey(signer)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lis.Close() })
	f.addr = lis.Addr().String()
	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			go f.handle(conn, cfg)
		}
	}()
	return f
}

func TestPinnedHostKeyAlgorithms(t *testing.T) {
	up := startUpstream(t)
	cfg, _ := baseConfig(t, up)
	srv, err := New(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := srv.clientCfg.HostKeyAlgorithms; len(got) != 1 || got[0] != ssh.KeyAlgoED25519 {
		t.Errorf("ed25519 pinned algorithms = %v, want [ssh-ed25519]", got)
	}

	// RSA pin expands to the rsa-sha2 signature algorithms for the
	// same key, SHA-1 ssh-rsa last.
	rsaSigner, rsaPub := rsaHostKey(t)
	rsaCfg := cfg
	rsaCfg.UpstreamHostKey = string(ssh.MarshalAuthorizedKey(rsaPub))
	srv, err = New(rsaCfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	if got := srv.clientCfg.HostKeyAlgorithms; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("rsa pinned algorithms = %v, want %v", got, want)
	}

	// RSA host certificate pin expands the same way in cert form.
	cert := &ssh.Certificate{
		Key: rsaPub, CertType: ssh.HostCert,
		ValidPrincipals: []string{"upstream.internal"},
		ValidAfter:      0, ValidBefore: ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, rsaSigner); err != nil {
		t.Fatal(err)
	}
	certCfg := cfg
	certCfg.UpstreamHostKey = string(ssh.MarshalAuthorizedKey(cert))
	srv, err = New(certCfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want = []string{ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSAv01}
	if got := srv.clientCfg.HostKeyAlgorithms; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("rsa cert pinned algorithms = %v, want %v", got, want)
	}

	// Local-development insecure mode pins nothing.
	insecureCfg := cfg
	insecureCfg.UpstreamHostKey = ""
	insecureCfg.UpstreamInsecureSkipVerify = true
	srv, err = New(insecureCfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(srv.clientCfg.HostKeyAlgorithms) != 0 {
		t.Errorf("insecure algorithms = %v, want none", srv.clientCfg.HostKeyAlgorithms)
	}
}

// TestMultiHostKeyUpstreamNegotiatesPinnedKey is the regression the
// algorithm pin fixes: the upstream offers RSA and Ed25519 host
// keys, and a session must succeed whichever one is pinned.
func TestMultiHostKeyUpstreamNegotiatesPinnedKey(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	rsaSigner, rsaPub := rsaHostKey(t)
	// RSA offered first, Ed25519 pinned.
	up := startMultiKeyUpstream(t, rsaSigner, edSigner)
	cfg, signer := baseConfig(t, up)
	cfg.UpstreamHostKey = string(ssh.MarshalAuthorizedKey(edSigner.PublicKey()))
	addr, _ := startProxy(t, cfg, Options{})
	alice := dialClient(t, addr, "alice", ssh.PublicKeys(signer))
	sess, err := alice.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.Output("ls")
	if err != nil || !strings.Contains(string(out), "ran: ls") {
		t.Errorf("ed25519-pinned exec via multi-key upstream = %q,%v", out, err)
	}
	sess.Close()
	alice.Close()

	// Ed25519 offered first, RSA pinned.
	up2 := startMultiKeyUpstream(t, edSigner, rsaSigner)
	cfg2, signer2 := baseConfig(t, up2)
	cfg2.UpstreamHostKey = string(ssh.MarshalAuthorizedKey(rsaPub))
	addr2, _ := startProxy(t, cfg2, Options{})
	alice2 := dialClient(t, addr2, "alice", ssh.PublicKeys(signer2))
	sess, err = alice2.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err = sess.Output("ls")
	if err != nil || !strings.Contains(string(out), "ran: ls") {
		t.Errorf("rsa-pinned exec via multi-key upstream = %q,%v", out, err)
	}
	sess.Close()
	alice2.Close()

	// A pinned key the upstream does not hold still fails closed:
	// the session opens to the proxy, then dies on upstream dial.
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := ssh.NewSignerFromKey(otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg3, signer3 := baseConfig(t, up)
	cfg3.UpstreamHostKey = string(ssh.MarshalAuthorizedKey(otherSigner.PublicKey()))
	addr3, _ := startProxy(t, cfg3, Options{})
	alice3 := dialClient(t, addr3, "alice", ssh.PublicKeys(signer3))
	sess, err = alice3.NewSession()
	if err == nil {
		if _, err := sess.Output("ls"); err == nil {
			t.Error("exec with wrong pinned host key must fail")
		}
		sess.Close()
	}
	alice3.Close()
}

func rsaHostKey(t *testing.T) (ssh.Signer, ssh.PublicKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer, signer.PublicKey()
}
