package wasmplugin

// HTTP/gRPC judge plugins. A judge is an operator-configured
// endpoint that returns a safety decision. Unlike a wasm plugin
// (sandboxed on the agent host, sees the governed text), a judge
// is off-host, so it only ever receives redacted statement
// metadata: protocol/actor/resource/action, a keyed digest of the redacted text and
// length, and a literal-scrubbed rendering (quoted strings, numbers,
// emails, SSNs, card numbers, UUIDs, long tokens, and
// key=value secrets replaced). Raw sensitive values never leave
// the agent host, and judges cannot serve the mask hook.
//
// Egress is allowlisted to exactly the configured endpoint: no
// redirects, no proxy from the environment, dials only to the
// configured host:port. Plaintext is loopback-only; anything else
// needs https/grpcs. Cloud-metadata literal addresses are refused
// even when configured. Every call is deadline- and size-capped,
// and the response schema is strictly validated; any failure
// follows the plugin's on_error (deny/hold), never silent allow
// for a fail-closed plugin.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

// JudgeMethod is the gRPC method a judge server implements. The
// wire payload is the same JSON document as the HTTP judge (JSON
// codec, content-subtype "json"); there is no generated stub — a
// server registers this method with a JSON codec and replies with
// the response JSON. See docs/ssh-rdp-wasm.md.
const JudgeMethod = "/curlix.plugin.v1.Judge/Judge"

const (
	maxRedactedText = 8192
	maxReasonRunes  = 512
	maxMetaField    = 256
)

// judgePayload is the only document a remote judge receives.
type judgePayload struct {
	Kind            Kind   `json:"kind"`
	Protocol        string `json:"protocol"`
	Actor           string `json:"actor,omitempty"`
	Resource        string `json:"resource,omitempty"`
	Action          string `json:"action,omitempty"`
	StatementHash   string `json:"statement_hash"`
	StatementLength int    `json:"statement_length"`
	RedactedText    string `json:"redacted_text"`
}

var (
	reQuoted   = regexp.MustCompile(`'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.)*"|` + "`(?:[^`\\\\]|\\\\.)*`")
	reSecretKV = regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api[_-]?key|authorization)\b(\s*[:=]\s*)\S+`)
	reEmail    = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	reSSN      = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	reCard     = regexp.MustCompile(`\b(?:\d[ \-]?){12,18}\d\b`)
	reUUID     = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reLongTok  = regexp.MustCompile(`[A-Za-z0-9+/=_.\-]{24,}`)
	reNumber   = regexp.MustCompile(`\b\d+(?:\.\d+)?\b`)
)

// RedactText scrubs literals from governed text for a remote
// judge, keeping structure/keywords a judge needs to decide
// (DELETE FROM users WHERE id = ?). It is defense in depth on top
// of never sending result values: statement literals are the
// sensitive part, and every literal shape we know is replaced.
func RedactText(s string) string {
	s = reQuoted.ReplaceAllString(s, "'?'")
	s = reSecretKV.ReplaceAllString(s, "$1$2?")
	s = reEmail.ReplaceAllString(s, "[email]")
	s = reSSN.ReplaceAllString(s, "[ssn]")
	s = reCard.ReplaceAllString(s, "[card]")
	s = reUUID.ReplaceAllString(s, "[uuid]")
	s = reLongTok.ReplaceAllString(s, "[token]")
	s = reNumber.ReplaceAllString(s, "?")
	if len(s) > maxRedactedText {
		s = s[:maxRedactedText]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

func metaField(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > maxMetaField {
		s = s[:maxMetaField]
	}
	return s
}

// statementDigestKey keys the judge statement digest. It is
// generated per process and never leaves the agent host, so the
// digest a judge receives is a correlation value only: the judge
// cannot dictionary-confirm candidate statement text against it,
// and digests are not reproducible across restarts.
var statementDigestKey = newStatementDigestKey(rand.Read)

func newStatementDigestKey(read func([]byte) (int, error)) []byte {
	key := make([]byte, 32)
	if _, err := read(key); err != nil {
		// No key, no safe digest: fail closed at startup rather
		// than fall back to an unkeyed hash of statement text.
		panic("wasmplugin: statement digest key: " + err.Error())
	}
	return key
}

// statementIntegrityDigest correlates a judge payload with the
// redacted statement text it carries. The input is already
// redacted (literals/secrets scrubbed by RedactText) and the
// digest is HMAC-SHA256 under the per-process key above; this is
// not credential storage or auth, and no raw or redacted
// statement text is recoverable from it off-host.
func statementIntegrityDigest(redactedText string) string {
	mac := hmac.New(sha256.New, statementDigestKey)
	mac.Write([]byte(redactedText))
	return hex.EncodeToString(mac.Sum(nil))
}

func buildPayload(cfg Config, in Input) judgePayload {
	redactedText := RedactText(in.Text)
	return judgePayload{
		Kind:            cfg.evalKind(),
		Protocol:        metaField(in.Protocol),
		Actor:           metaField(in.Actor),
		Resource:        metaField(in.Resource),
		Action:          metaField(in.Action),
		StatementHash:   statementIntegrityDigest(redactedText),
		StatementLength: len(in.Text),
		RedactedText:    redactedText,
	}
}

// parseJudgeResponse strictly validates a judge reply:
// {"decision":"allow|hold|deny|block","reason":"…"} and nothing
// else. deny and block both mean block.
func parseJudgeResponse(name string, raw []byte) (Output, error) {
	var out Output
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return Output{}, fmt.Errorf("plugin %q response: %w", name, err)
	}
	if dec.More() {
		return Output{}, fmt.Errorf("plugin %q response: trailing data", name)
	}
	if out.Text != "" {
		return Output{}, fmt.Errorf("plugin %q response: text is not part of the judge schema", name)
	}
	if utf8.RuneCountInString(out.Reason) > maxReasonRunes {
		return Output{}, fmt.Errorf("plugin %q response: reason exceeds %d characters", name, maxReasonRunes)
	}
	switch strings.ToLower(strings.TrimSpace(string(out.Decision))) {
	case "allow":
		out.Decision = Allow
	case "hold":
		out.Decision = Hold
	case "deny", "block":
		out.Decision = Block
	default:
		return Output{}, fmt.Errorf("plugin %q returned invalid decision %q", name, out.Decision)
	}
	return out, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isMetadataHost(host string) bool {
	switch host {
	case "169.254.169.254", "fd00:ec2::254", "metadata.google.internal":
		return true
	}
	return false
}

// validateJudgeURL enforces the endpoint shape: https/grpcs
// anywhere, plaintext http/grpc on loopback only, no userinfo or
// fragment, no cloud-metadata literal.
func validateJudgeURL(proto, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("url: %w", err)
	}
	if u.User != nil {
		return fmt.Errorf("url must not carry userinfo; use the token secret ref")
	}
	if u.Fragment != "" {
		return fmt.Errorf("url must not carry a fragment")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("url host is required")
	}
	if isMetadataHost(strings.ToLower(host)) {
		return fmt.Errorf("url host %q is a cloud-metadata address; refusing", host)
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("url port %q is invalid", port)
		}
	}
	switch proto {
	case ProtocolHTTP:
		switch u.Scheme {
		case "https":
		case "http":
			if !isLoopbackHost(host) {
				return fmt.Errorf("http judge url must be https (plaintext http is loopback-only)")
			}
		default:
			return fmt.Errorf("http judge url scheme %q must be https", u.Scheme)
		}
	case ProtocolGRPC:
		if u.Path != "" && u.Path != "/" {
			return fmt.Errorf("grpc judge url must be grpcs://host:port with no path")
		}
		if u.Port() == "" {
			return fmt.Errorf("grpc judge url must carry an explicit port")
		}
		switch u.Scheme {
		case "grpcs":
		case "grpc":
			if !isLoopbackHost(host) {
				return fmt.Errorf("grpc judge url must be grpcs (plaintext grpc is loopback-only)")
			}
		default:
			return fmt.Errorf("grpc judge url scheme %q must be grpcs", u.Scheme)
		}
	}
	return nil
}

// --- HTTP judge -------------------------------------------------------------

type httpJudge struct {
	cfg     Config
	timeout time.Duration
	url     string
	client  *http.Client
}

func newHTTPJudge(cfg Config) (*httpJudge, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	timeout, _ := cfg.timeout() // validated above
	u, _ := url.Parse(cfg.URL)  // validated above
	allowHost := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			allowHost = net.JoinHostPort(u.Hostname(), "443")
		} else {
			allowHost = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		Proxy: nil, // no environment proxy: egress is the configured endpoint only
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != allowHost {
				return nil, fmt.Errorf("plugin %q egress to %q refused; allowlist is %q", cfg.Name, addr, allowHost)
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	return &httpJudge{
		cfg: cfg, timeout: timeout, url: cfg.URL,
		client: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse // redirects are off-allowlist egress
			},
		},
	}, nil
}

func (j *httpJudge) Name() string       { return j.cfg.Name }
func (j *httpJudge) Enforced() bool     { return j.cfg.EnforcedOrDefault() }
func (j *httpJudge) Serves(k Kind) bool { return j.cfg.Serves(k) }
func (j *httpJudge) config() Config     { return j.cfg }
func (j *httpJudge) Close(context.Context) error {
	j.client.CloseIdleConnections()
	return nil
}

func (j *httpJudge) Mask(context.Context, Input) (string, error) {
	return "", fmt.Errorf("plugin %q: http judges cannot mask", j.cfg.Name)
}

func (j *httpJudge) Evaluate(ctx context.Context, in Input) (Output, error) {
	payload, _ := json.Marshal(buildPayload(j.cfg, in)) // plain data
	ctx, cancel := context.WithTimeout(ctx, j.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, j.url, bytes.NewReader(payload))
	if err != nil {
		return Output{}, fmt.Errorf("plugin %q: %w", j.cfg.Name, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if j.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+j.cfg.Token)
	}
	resp, err := j.client.Do(req)
	if err != nil {
		return Output{}, fmt.Errorf("plugin %q judge call: %w", j.cfg.Name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return Output{}, fmt.Errorf("plugin %q judge returned status %d", j.cfg.Name, resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		return Output{}, fmt.Errorf("plugin %q judge returned content-type %q, want application/json", j.cfg.Name, ct)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(j.cfg.maxOutput())+1))
	if err != nil {
		return Output{}, fmt.Errorf("plugin %q judge read: %w", j.cfg.Name, err)
	}
	// Response size is capped by MaxCallRecvMsgSize above.
	return parseJudgeResponse(j.cfg.Name, raw)
}

// --- gRPC judge -------------------------------------------------------------

// jsonCodec carries the judge JSON document as the gRPC message
// bytes (content-subtype "json").
type jsonCodec struct{}

func (jsonCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("wasmplugin: json codec cannot marshal %T", v)
	}
	return append([]byte{}, b...), nil
}

func (jsonCodec) Unmarshal(data []byte, v any) error {
	p, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("wasmplugin: json codec cannot unmarshal into %T", v)
	}
	*p = append([]byte{}, data...)
	return nil
}

func (jsonCodec) Name() string { return "json" }

// Seam for fault-injection tests.
var grpcNewClient = grpc.NewClient

type grpcJudge struct {
	cfg     Config
	timeout time.Duration
	conn    *grpc.ClientConn
}

func newGRPCJudge(cfg Config) (*grpcJudge, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	timeout, _ := cfg.timeout() // validated above
	u, _ := url.Parse(cfg.URL)  // validated above
	var creds credentials.TransportCredentials
	if u.Scheme == "grpcs" {
		creds = credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname()})
	} else {
		creds = insecure.NewCredentials() // loopback only, validated above
	}
	// NewClient is lazy: an unreachable judge fails each call and
	// follows on_error (fail closed), instead of blocking startup
	// on a dependency the operator may start after the agent.
	conn, err := grpcNewClient(u.Host,
		grpc.WithTransportCredentials(creds),
		grpc.WithDefaultCallOptions(
			grpc.ForceCodec(jsonCodec{}),
			grpc.MaxCallRecvMsgSize(cfg.maxOutput()),
			grpc.MaxCallSendMsgSize(maxRedactedText+4096),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("plugin %q: %w", cfg.Name, err)
	}
	return &grpcJudge{cfg: cfg, timeout: timeout, conn: conn}, nil
}

func (j *grpcJudge) Name() string       { return j.cfg.Name }
func (j *grpcJudge) Enforced() bool     { return j.cfg.EnforcedOrDefault() }
func (j *grpcJudge) Serves(k Kind) bool { return j.cfg.Serves(k) }
func (j *grpcJudge) config() Config     { return j.cfg }
func (j *grpcJudge) Close(context.Context) error {
	return j.conn.Close()
}

func (j *grpcJudge) Mask(context.Context, Input) (string, error) {
	return "", fmt.Errorf("plugin %q: grpc judges cannot mask", j.cfg.Name)
}

func (j *grpcJudge) Evaluate(ctx context.Context, in Input) (Output, error) {
	payload, _ := json.Marshal(buildPayload(j.cfg, in)) // plain data
	ctx, cancel := context.WithTimeout(ctx, j.timeout)
	defer cancel()
	if j.cfg.Token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+j.cfg.Token)
	}
	var raw []byte
	if err := j.conn.Invoke(ctx, JudgeMethod, payload, &raw); err != nil {
		return Output{}, fmt.Errorf("plugin %q judge call: %w", j.cfg.Name, err)
	}
	// Response size is capped by MaxCallRecvMsgSize above.
	return parseJudgeResponse(j.cfg.Name, raw)
}
