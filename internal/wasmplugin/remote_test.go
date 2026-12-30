package wasmplugin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"unicode/utf8"
)

const testSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestPluginConfigValidateNewSurface(t *testing.T) {
	bad := []Config{
		{Name: "a", Protocol: "exec", Module: "x.wasm"},
		{Name: "a", Protocol: "wasm"},
		{Name: "a", Module: "x.wasm", Path: "y.wasm"},
		{Name: "a", Module: "x.wasm", URL: "https://judge.internal"},
		{Name: "a", Module: "x.wasm", Token: "t"},
		{Name: "a", Module: "x.wasm", SHA256: "abc"},
		{Name: "a", Module: "x.wasm", SHA256: strings.Repeat("z", 64)},
		{Name: "a", Module: "x.wasm", OnError: "allow"},
		{Name: "a", Protocol: "http"},
		{Name: "a", Protocol: "http", URL: "https://judge.internal", Module: "x.wasm"},
		{Name: "a", Protocol: "http", URL: "https://judge.internal", SHA256: testSHA},
		{Name: "a", Protocol: "http", URL: "https://judge.internal", MemoryPages: 1},
		{Name: "a", Protocol: "http", URL: "https://judge.internal", Hooks: []string{"mask"}},
		{Name: "a", Protocol: "grpc", URL: "grpcs://judge.internal:443", Hooks: []string{"mask"}},
		{Name: "a", Protocol: "http", URL: "http://judge.internal/judge"},
		{Name: "a", Protocol: "http", URL: "ftp://judge.internal"},
		{Name: "a", Protocol: "http", URL: "https://user:pass@judge.internal"},
		{Name: "a", Protocol: "http", URL: "https://judge.internal/#frag"},
		{Name: "a", Protocol: "http", URL: "https://169.254.169.254/latest"},
		{Name: "a", Protocol: "http", URL: "https://metadata.google.internal"},
		{Name: "a", Protocol: "http", URL: "https://judge.internal:99999"},
		{Name: "a", Protocol: "http", URL: "https://"},
		{Name: "a", Protocol: "http", URL: "://bad"},
		{Name: "a", Protocol: "grpc", URL: "grpc://judge.internal:50051"},
		{Name: "a", Protocol: "grpc", URL: "grpcs://judge.internal"},
		{Name: "a", Protocol: "grpc", URL: "grpcs://judge.internal:443/path"},
		{Name: "a", Protocol: "grpc", URL: "https://judge.internal:443"},
	}
	for _, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("Validate(%+v) = nil, want error", c)
		}
	}
	good := []Config{
		{Name: "w", Module: "x.wasm", SHA256: "sha256:" + testSHA, Hooks: []string{"safety_rule", "mask", "judge"}, OnError: "hold"},
		{Name: "h", Protocol: "http", URL: "https://judge.internal/judge", Hooks: []string{"judge"}, OnError: "deny"},
		{Name: "h2", Protocol: "http", URL: "http://127.0.0.1:8080/judge"},
		{Name: "h3", Protocol: "http", URL: "http://localhost/judge"},
		{Name: "g", Protocol: "grpc", URL: "grpcs://judge.internal:443"},
		{Name: "g2", Protocol: "grpc", URL: "grpc://[::1]:50051"},
	}
	for _, c := range good {
		if err := c.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v", c, err)
		}
	}
	judge := Config{Name: "j", Protocol: "http", URL: "https://j.internal", Hooks: []string{"judge"}}
	if !judge.Serves(KindSafetyRule) || !judge.Serves(KindJudge) || judge.Serves(KindMask) {
		t.Error("judge must serve safety path, not mask")
	}
	if judge.evalKind() != KindJudge {
		t.Error("judge-only plugin must stamp kind=judge")
	}
	both := Config{Name: "b", Module: "x", Hooks: []string{"judge", "safety_rule"}}
	if both.evalKind() != KindSafetyRule {
		t.Error("safety+judge plugin must stamp kind=safety-rule")
	}
	if d, ok := (Config{OnError: "deny"}).OnErrorDecision(); !ok || d != Block {
		t.Error("on_error deny must map to block")
	}
	if d, ok := (Config{OnError: "hold"}).OnErrorDecision(); !ok || d != Hold {
		t.Error("on_error hold must map to hold")
	}
	if _, ok := (Config{}).OnErrorDecision(); ok {
		t.Error("empty on_error must not resolve")
	}
	off := false
	if !(Config{Enforced: &off, OnError: "hold"}).FailClosed() {
		t.Error("on_error must make advisory plugin fail closed")
	}
	if (Config{Enforced: &off}).FailClosed() {
		t.Error("advisory without on_error must not fail closed")
	}
	if (Config{Module: "m", Path: "m"}).ModulePath() != "m" || (Config{Path: "p"}).ModulePath() != "p" {
		t.Error("ModulePath resolution mismatch")
	}
	if (Config{}).ProtocolOrDefault() != ProtocolWASM || (Config{Protocol: " HTTP "}).ProtocolOrDefault() != ProtocolHTTP {
		t.Error("ProtocolOrDefault mismatch")
	}
	// ParseConfigs: wasm without sha256 is a startup error.
	if _, err := ParseConfigs(`[{"name":"a","module":"x.wasm"}]`); err == nil || !strings.Contains(err.Error(), "sha256 is required") {
		t.Errorf("wasm without sha256 = %v", err)
	}
	cfgs, err := ParseConfigs(`[{"name":"j","protocol":"http","url":"https://j.internal","hooks":["judge"],"onError":"hold"}]`)
	if err != nil || len(cfgs) != 1 || cfgs[0].OnError != "hold" {
		t.Errorf("ParseConfigs judge = %+v,%v", cfgs, err)
	}
}

func TestSHA256VerifyBeforeLoad(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "fixture.wasm")
	if err := os.WriteFile(path, fixtureWasm, 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := ModuleFileDigest(path)
	if err != nil || sum != moduleIntegrityDigest(fixtureWasm) {
		t.Fatalf("ModuleFileDigest = %q,%v", sum, err)
	}
	if _, err := ModuleFileDigest(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("ModuleFileDigest missing must error")
	}
	if _, err := Load(ctx, Config{Name: "a", Path: path}); err == nil || !strings.Contains(err.Error(), "sha256 is required") {
		t.Errorf("Load without sha256 = %v", err)
	}
	if _, err := Load(ctx, Config{Name: "a", Path: path, SHA256: testSHA}); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Errorf("Load wrong sha256 = %v", err)
	}
	p, err := Load(ctx, Config{Name: "a", Module: path, SHA256: "sha256:" + sum})
	if err != nil {
		t.Fatal(err)
	}
	p.Close(ctx)
	if _, err := Compile(ctx, Config{Name: "a", Module: "x", SHA256: testSHA}, fixtureWasm); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Errorf("Compile wrong sha256 = %v", err)
	}
	if _, err := Load(ctx, Config{Name: "j", Protocol: "http", URL: "https://j.internal"}); err == nil || !strings.Contains(err.Error(), "LoadSet") {
		t.Errorf("Load remote = %v", err)
	}
	// Bytes larger than the stat size are refused (swap between
	// stat and read).
	origStat, origRead := osStat, osReadFile
	defer func() { osStat, osReadFile = origStat, origRead }()
	osStat = func(string) (os.FileInfo, error) { return fakeInfo{size: 10}, nil }
	big := make([]byte, maxPluginFileSize+1)
	osReadFile = func(string) ([]byte, error) { return big, nil }
	if _, err := Load(ctx, Config{Name: "a", Path: "x.wasm", SHA256: moduleIntegrityDigest(big)}); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("Load oversized bytes = %v", err)
	}
}

func TestStatementDigestIsKeyedHMAC(t *testing.T) {
	redacted := RedactText("DELETE FROM users WHERE password='hunter2' AND id=42")
	digest := statementIntegrityDigest(redacted)
	plain := sha256.Sum256([]byte(redacted))
	if digest == hex.EncodeToString(plain[:]) {
		t.Error("statement digest must be keyed, not plain SHA-256 of the text")
	}
	if len(digest) != 64 || digest != statementIntegrityDigest(redacted) {
		t.Errorf("digest must be stable 64-hex within the process: %q", digest)
	}
	if digest == statementIntegrityDigest(redacted+" ") {
		t.Error("different redacted text must digest differently")
	}
	if len(statementDigestKey) != 32 {
		t.Errorf("statement digest key = %d bytes, want 32", len(statementDigestKey))
	}
	defer func() {
		if recover() == nil {
			t.Error("key generation failure must fail closed (panic)")
		}
	}()
	newStatementDigestKey(func([]byte) (int, error) { return 0, errors.New("rand boom") })
}

func TestRedactTextScrubsLiterals(t *testing.T) {
	in := "DELETE FROM users WHERE email='alice@example.com' AND ssn='123-45-6789' " +
		"AND card=4111-1111-1111-1111 AND id=42 AND ref='550e8400-e29b-41d4-a716-446655440000' " +
		`AND note="hunter2secret" AND password=hunter2 AND token: abcdefghijklmnopqrstuvwxyz0123456789`
	out := RedactText(in)
	for _, leak := range []string{"alice@example.com", "123-45-6789", "4111", "42", "550e8400", "hunter2", "abcdefghijklmnopqrstuvwxyz"} {
		if strings.Contains(out, leak) {
			t.Errorf("redacted text leaks %q: %s", leak, out)
		}
	}
	if !strings.HasPrefix(out, "DELETE FROM users WHERE") {
		t.Errorf("structure must survive: %s", out)
	}
	long := RedactText(strings.Repeat("SELECT a FROM t WHERE x = 'y' AND ", 1000))
	if len(long) > maxRedactedText {
		t.Errorf("redacted text %d bytes exceeds cap", len(long))
	}
	if got := metaField("a\x00b\x7fc" + strings.Repeat("x", 300)); len(got) != maxMetaField || strings.ContainsAny(got, "\x00\x7f") {
		t.Errorf("metaField = %q", got)
	}
}

func judgeServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *[]byte, *http.Header) {
	t.Helper()
	var body []byte
	var header http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		header = r.Header.Clone()
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &body, &header
}

func TestHTTPJudgeAllowHoldDenyAndRedaction(t *testing.T) {
	ctx := context.Background()
	for decision, want := range map[string]Decision{"allow": Allow, "hold": Hold, "deny": Block, "block": Block} {
		srv, body, header := judgeServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"decision":"`+decision+`","reason":"judged"}`)
		})
		set, err := LoadSet(ctx, []Config{{
			Name: "judge", Protocol: "http", URL: srv.URL + "/judge",
			Hooks: []string{"judge"}, OnError: "deny", Token: "judge-token-1", Timeout: "2s",
		}})
		if err != nil {
			t.Fatal(err)
		}
		if !set.HasSafetyRule() || !set.HasJudge() || set.HasMask() || set.Len() != 1 {
			t.Error("judge set accessors mismatch")
		}
		got, reason, err := set.EvaluateAll(ctx, Input{
			Protocol: "postgres", Actor: "alice", Resource: "orders", Action: "statement",
			Text: "DELETE FROM users WHERE email='alice@example.com' AND id=42",
		})
		if err != nil || got != want || (want != Allow && reason != "judged") {
			t.Errorf("decision %s: got %v %q %v", decision, got, reason, err)
		}
		var payload judgePayload
		if err := json.Unmarshal(*body, &payload); err != nil {
			t.Fatal(err)
		}
		if payload.Kind != KindJudge || payload.StatementHash == "" || payload.StatementLength == 0 {
			t.Errorf("payload metadata mismatch: %+v", payload)
		}
		if payload.StatementHash != statementIntegrityDigest(payload.RedactedText) {
			t.Errorf("statement digest must cover redacted text only: %+v", payload)
		}
		if strings.Contains(string(*body), "alice@example.com") || strings.Contains(payload.RedactedText, "42") {
			t.Errorf("raw sensitive value reached judge: %s", *body)
		}
		if header.Get("Authorization") != "Bearer judge-token-1" {
			t.Error("judge token not sent as bearer")
		}
		set.Close(ctx)
	}
}

func TestHTTPJudgeFailuresFollowOnError(t *testing.T) {
	ctx := context.Background()
	cases := map[string]http.HandlerFunc{
		"status 500": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) },
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://elsewhere.internal/")
			w.WriteHeader(302)
		},
		"bad json": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, "not json")
		},
		"unknown field": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"decision":"allow","surprise":true}`)
		},
		"trailing data": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"decision":"allow"} {"decision":"allow"}`)
		},
		"text field": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"decision":"allow","text":"x"}`)
		},
		"bad decision": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"decision":"maybe"}`)
		},
		"long reason": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"decision":"allow","reason":"`+strings.Repeat("x", maxReasonRunes+1)+`"}`)
		},
		"wrong content type": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `{"decision":"allow"}`)
		},
		"oversized": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"decision":"allow","reason":"`+strings.Repeat("x", 5000)+`"}`)
		},
		"slow": func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(300 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"decision":"allow"}`)
		},
	}
	for name, handler := range cases {
		for onError, want := range map[string]Decision{"deny": Block, "hold": Hold} {
			srv, _, _ := judgeServer(t, handler)
			maxOut := 0
			if name == "oversized" {
				maxOut = 1024
			}
			set, err := LoadSet(ctx, []Config{{
				Name: "judge", Protocol: "http", URL: srv.URL, Hooks: []string{"judge"},
				OnError: onError, Timeout: "100ms", MaxOutputBytes: maxOut,
			}})
			if err != nil {
				t.Fatal(err)
			}
			got, _, err := set.EvaluateAll(ctx, Input{Protocol: "postgres", Text: "SELECT 1"})
			if got != want || err == nil {
				t.Errorf("%s on_error=%s: got %v err %v, want %v with error", name, onError, got, err, want)
			}
			set.Close(ctx)
		}
	}
	// Unreachable judge: deny blocks, advisory allows with error.
	off := false
	for _, tc := range []struct {
		cfg  Config
		want Decision
	}{
		{Config{Name: "j", Protocol: "http", URL: "http://127.0.0.1:1/judge", Hooks: []string{"judge"}, OnError: "deny", Timeout: "500ms"}, Block},
		{Config{Name: "j", Protocol: "http", URL: "http://127.0.0.1:1/judge", Hooks: []string{"judge"}, Enforced: &off, Timeout: "500ms"}, Allow},
	} {
		set, err := LoadSet(ctx, []Config{tc.cfg})
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := set.EvaluateAll(ctx, Input{Text: "SELECT 1"})
		if got != tc.want || err == nil {
			t.Errorf("unreachable %+v: got %v err %v want %v", tc.cfg, got, err, tc.want)
		}
		set.Close(ctx)
	}
	// Invalid judge config fails LoadSet; mask on a judge errors.
	if _, err := LoadSet(ctx, []Config{{Name: "j", Protocol: "http", URL: "http://judge.internal"}}); err == nil {
		t.Error("LoadSet plaintext remote judge must error")
	}
	j, err := newHTTPJudge(Config{Name: "j", Protocol: "http", URL: "https://j.internal"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Mask(ctx, Input{Text: "x"}); err == nil {
		t.Error("http judge Mask must error")
	}
	if j.Name() != "j" || !j.Enforced() || !j.Serves(KindSafetyRule) || j.config().Name != "j" {
		t.Error("http judge accessors mismatch")
	}
	j.Close(ctx)
	// Egress allowlist: dialing any other host:port is refused.
	tr := j.client.Transport.(*http.Transport)
	if _, err := tr.DialContext(ctx, "tcp", "elsewhere.internal:443"); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Errorf("off-allowlist dial = %v", err)
	}
}

func TestOnErrorHoldLetsLaterBlockWin(t *testing.T) {
	ctx := context.Background()
	srv, _, _ := judgeServer(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	blockSrv, _, _ := judgeServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"decision":"deny","reason":"no"}`)
	})
	set, err := LoadSet(ctx, []Config{
		{Name: "flaky", Protocol: "http", URL: srv.URL, Hooks: []string{"judge"}, OnError: "hold", Timeout: "1s"},
		{Name: "strict", Protocol: "http", URL: blockSrv.URL, Hooks: []string{"judge"}, OnError: "deny", Timeout: "1s"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close(ctx)
	got, reason, err := set.EvaluateAll(ctx, Input{Text: "SELECT 1"})
	if got != Block || reason != "no" || err == nil {
		t.Errorf("hold-then-block = %v %q %v", got, reason, err)
	}
	// Wasm mask plugin with on_error hold still fails closed.
	masker := loadFixture(t, Config{Hooks: []string{"mask"}, OnError: "hold"})
	maskSet := &Set{plugins: []runner{masker}}
	if _, err := maskSet.MaskAll(ctx, Input{Text: "EXIT3 now"}); err == nil || !strings.Contains(err.Error(), ErrEnforcedPlugin.Error()) {
		t.Errorf("mask on_error hold = %v, want fail closed", err)
	}
	// Decide honors on_error for wasm plugins.
	p := loadFixture(t, Config{OnError: "hold"})
	if d, err := Decide(p, Output{}, io.ErrUnexpectedEOF); d != Hold || err == nil {
		t.Errorf("Decide on_error hold = %v,%v", d, err)
	}
}

// grpcJudgeServer registers JudgeMethod with the JSON codec.
func grpcJudgeServer(t *testing.T, reply string, gotPayload *[]byte, gotAuth *string) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.ForceServerCodec(jsonCodec{}))
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: "curlix.plugin.v1.Judge",
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{{
			MethodName: "Judge",
			Handler: func(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
				var raw []byte
				if err := dec(&raw); err != nil {
					return nil, err
				}
				*gotPayload = raw
				if md, ok := metadata.FromIncomingContext(ctx); ok {
					*gotAuth = strings.Join(md.Get("authorization"), ",")
				}
				return []byte(reply), nil
			},
		}},
	}, nil)
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

func TestGRPCJudge(t *testing.T) {
	ctx := context.Background()
	var payload []byte
	var auth string
	addr := grpcJudgeServer(t, `{"decision":"hold","reason":"grpc judged"}`, &payload, &auth)
	set, err := LoadSet(ctx, []Config{{
		Name: "grpc-judge", Protocol: "grpc", URL: "grpc://" + addr,
		Hooks: []string{"judge"}, OnError: "deny", Token: "grpc-token-1", Timeout: "2s",
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, reason, err := set.EvaluateAll(ctx, Input{
		Protocol: "postgres", Action: "statement",
		Text: "DROP TABLE users WHERE email='alice@example.com'",
	})
	if err != nil || got != Hold || reason != "grpc judged" {
		t.Errorf("grpc judge = %v %q %v", got, reason, err)
	}
	if strings.Contains(string(payload), "alice@example.com") {
		t.Errorf("raw value reached grpc judge: %s", payload)
	}
	if auth != "Bearer grpc-token-1" {
		t.Errorf("grpc auth metadata = %q", auth)
	}
	set.Close(ctx)

	// Bad reply and unreachable endpoint follow on_error.
	var p2 []byte
	var a2 string
	badAddr := grpcJudgeServer(t, `{"decision":"maybe"}`, &p2, &a2)
	for _, url := range []string{"grpc://" + badAddr, "grpc://127.0.0.1:1"} {
		set, err := LoadSet(ctx, []Config{{
			Name: "g", Protocol: "grpc", URL: url, Hooks: []string{"judge"},
			OnError: "hold", Timeout: "500ms",
		}})
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := set.EvaluateAll(ctx, Input{Text: "SELECT 1"})
		if got != Hold || err == nil {
			t.Errorf("grpc judge %s failure = %v,%v want hold with error", url, got, err)
		}
		set.Close(ctx)
	}
	if _, err := LoadSet(ctx, []Config{{Name: "g", Protocol: "grpc", URL: "grpc://judge.internal:50051"}}); err == nil {
		t.Error("LoadSet plaintext remote grpc judge must error")
	}
	g, err := newGRPCJudge(Config{Name: "g", Protocol: "grpc", URL: "grpcs://judge.internal:443"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Mask(ctx, Input{Text: "x"}); err == nil {
		t.Error("grpc judge Mask must error")
	}
	if g.Name() != "g" || !g.Enforced() || !g.Serves(KindSafetyRule) || g.config().Name != "g" {
		t.Error("grpc judge accessors mismatch")
	}
	g.Close(ctx)
	// Codec rejects wrong types.
	if _, err := (jsonCodec{}).Marshal("x"); err == nil {
		t.Error("jsonCodec Marshal string must error")
	}
	var notBytes string
	if err := (jsonCodec{}).Unmarshal([]byte("x"), &notBytes); err == nil {
		t.Error("jsonCodec Unmarshal into string must error")
	}
	if (jsonCodec{}).Name() != "json" {
		t.Error("jsonCodec name mismatch")
	}
}

func TestJudgeCoverageEdges(t *testing.T) {
	ctx := context.Background()
	// Redaction cap landing mid-rune trims to valid UTF-8.
	out := RedactText("a" + strings.Repeat("é", 5000))
	if len(out) > maxRedactedText || !utf8.ValidString(out) {
		t.Errorf("mid-rune redaction = %d bytes valid=%v", len(out), utf8.ValidString(out))
	}
	// Default-port allowlist construction (https 443, http 80).
	for _, url := range []string{"https://judge.internal/judge", "http://localhost/judge"} {
		j, err := newHTTPJudge(Config{Name: "j", Protocol: "http", URL: url})
		if err != nil {
			t.Fatal(err)
		}
		j.Close(ctx)
	}
	// Request construction failure is an error, never a call.
	j, err := newHTTPJudge(Config{Name: "j", Protocol: "http", URL: "https://judge.internal"})
	if err != nil {
		t.Fatal(err)
	}
	j.url = "http://exa mple.invalid/"
	if _, err := j.Evaluate(ctx, Input{Text: "SELECT 1"}); err == nil {
		t.Error("invalid judge url at call time must error")
	}
	j.Close(ctx)
	// Truncated response body is a read error.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj := w.(http.Hijacker)
		conn, buf, _ := hj.Hijack()
		fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"decision\"")
		buf.Flush()
		conn.Close()
	}))
	defer srv.Close()
	set, err := LoadSet(ctx, []Config{{Name: "j", Protocol: "http", URL: srv.URL, Hooks: []string{"judge"}, OnError: "deny", Timeout: "2s"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := set.EvaluateAll(ctx, Input{Text: "SELECT 1"}); got != Block || err == nil {
		t.Errorf("truncated judge body = %v,%v want block with error", got, err)
	}
	set.Close(ctx)
	// gRPC client construction failure is a startup error.
	orig := grpcNewClient
	defer func() { grpcNewClient = orig }()
	grpcNewClient = func(string, ...grpc.DialOption) (*grpc.ClientConn, error) {
		return nil, errors.New("dial boom")
	}
	if _, err := newGRPCJudge(Config{Name: "g", Protocol: "grpc", URL: "grpcs://judge.internal:443"}); err == nil || !strings.Contains(err.Error(), "dial boom") {
		t.Errorf("grpc construct failure = %v", err)
	}
}
