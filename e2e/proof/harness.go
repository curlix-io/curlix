//go:build ignore

// Command harness is the local proof harness for the agent listeners.
// It is black-box: it starts fixture upstreams (a mock Slack Web API, a mock Teams connector, a
// mock MCP server, a local OIDC provider, a SAML identity provider
// signer, a generic gRPC upstream, a real OpenSSH server, and a
// fixture RDP upstream) on loopback, starts the built
// `curlix agent` binary with a generated curlix.yaml, drives real
// client requests through it, and asserts masked / held / blocked
// behavior with PASS/FAIL lines. Exit code is non-zero on any failure.
//
// Fixture proof is not live vendor proof: nothing here contacts a real
// Slack workspace or a real identity provider. The ssh harness uses
// the real OpenSSH client and server on loopback; the rdp harness
// proves connection-request policy only, not a live RDP session.
// See README.md for the real-workspace / real-IdP steps these
// fixtures stand in for.
//
// Usage (from the repository root, via run.sh):
//
//	bash e2e/proof/run.sh slack|teams|mcp|idp|grpc|governance|ssh|rdp
//
// The build-ignore tag keeps this program out of `go test ./...` and
// out of the hand-written coverage gate; it is run explicitly.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Dummy seed values only: example.com addresses, 555-01xx phones, and a
// never-issued-style SSN. Raw values must never appear in a masked
// response; that absence is what the assertions check.
const (
	seedEmail = "maya.patel@example.com"
	seedSSN   = "123-45-6789"
	seedPhone = "555-014-2288"
)

var failures int

func pass(format string, args ...any) {
	fmt.Printf("PASS "+format+"\n", args...)
}

func fail(format string, args ...any) {
	failures++
	fmt.Printf("FAIL "+format+"\n", args...)
}

func check(cond bool, format string, args ...any) {
	if cond {
		pass(format, args...)
	} else {
		fail(format, args...)
	}
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: harness slack|teams|mcp|idp|grpc|governance|ssh|rdp")
		os.Exit(2)
	}
	bin := os.Getenv("CURLIX_BIN")
	if bin == "" {
		bin = "bin/curlix"
	}
	var err error
	switch os.Args[1] {
	case "slack":
		err = runSlack(bin)
	case "mcp":
		err = runMCP(bin)
	case "idp":
		err = runIdP(bin)
	case "teams":
		err = runTeams(bin)
	case "grpc":
		err = runGRPC(bin)
	case "governance":
		err = runGovernance(bin)
	case "ssh":
		err = runSSH(bin)
	case "rdp":
		err = runRDP(bin)
	default:
		fmt.Fprintln(os.Stderr, "usage: harness slack|teams|mcp|idp|grpc|governance|ssh|rdp")
		os.Exit(2)
	}
	if err != nil {
		fail("harness error: %v", err)
	}
	if failures > 0 {
		fmt.Printf("proof %s FAIL (%d failed assertions)\n", os.Args[1], failures)
		os.Exit(1)
	}
	fmt.Printf("proof %s OK\n", os.Args[1])
}

// --- shared helpers -------------------------------------------------------

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func addr(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }

// agent is a running `curlix agent` subprocess with a generated config.
type agent struct {
	cmd    *exec.Cmd
	out    *bytes.Buffer
	dir    string
	cancel context.CancelFunc
}

func startAgent(bin, yaml string, env map[string]string) (*agent, error) {
	dir, err := os.MkdirTemp("", "curlix-proof-")
	if err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(dir, "curlix.yaml")
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "agent", "--config", cfgPath)
	// Hermetic environment: no inherited CURLIX_* config leaks in.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out := &bytes.Buffer{}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	return &agent{cmd: cmd, out: out, dir: dir, cancel: cancel}, nil
}

func (a *agent) stop() {
	a.cancel()
	_ = a.cmd.Wait()
	_ = os.RemoveAll(a.dir)
}

// waitHTTP polls until the URL answers (any status) or times out. On
// timeout the agent output is included so CI logs show why.
func (a *agent) waitHTTP(url string) error {
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url) //nolint:noctx // loopback probe
		if err == nil {
			resp.Body.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("agent did not come up at %s; output:\n%s", url, a.out.String())
}

func doReq(method, url, token string, body []byte, headers map[string]string) (int, []byte, error) {
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

func maskedOK(body []byte) bool {
	s := string(body)
	return !strings.Contains(s, seedEmail) && !strings.Contains(s, seedSSN) &&
		!strings.Contains(s, seedPhone)
}

// --- mock MCP upstream ----------------------------------------------------

// mockMCP is a fixture MCP server. It records every tools/call it
// actually executes, so assertions can prove held/blocked calls never
// reached it. Responses carry dummy PII that must come back masked.
type mockMCP struct {
	mu       sync.Mutex
	executed []string
	srv      *http.Server
	url      string
}

func startMockMCP() (*mockMCP, error) {
	m := &mockMCP{}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var result any
		switch req.Method {
		case "tools/list":
			result = map[string]any{"tools": []any{
				map[string]any{"name": "read_customer"},
				map[string]any{"name": "export_customers"},
				map[string]any{"name": "delete_customer"},
			}}
		case "tools/call":
			m.mu.Lock()
			m.executed = append(m.executed, req.Params.Name)
			m.mu.Unlock()
			result = map[string]any{
				"content": []any{map[string]any{
					"type": "text",
					"text": "Maya Patel " + seedEmail + " ssn " + seedSSN + " phone " + seedPhone,
				}},
				"structuredContent": map[string]any{"name": "Maya Patel", "ssn": seedSSN},
			}
		default:
			result = map[string]any{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req.ID, "result": result,
		})
	})
	m.srv = &http.Server{Addr: addr(port), Handler: mux}
	m.url = "http://" + addr(port) + "/mcp"
	go func() { _ = m.srv.ListenAndServe() }()
	return m, nil
}

func (m *mockMCP) count(tool string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, t := range m.executed {
		if t == tool {
			n++
		}
	}
	return n
}

func (m *mockMCP) close() { _ = m.srv.Close() }

func mcpCall(listenerURL, token, tool string, args map[string]any) (int, []byte, error) {
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args},
	})
	return doReq(http.MethodPost, listenerURL, token, body,
		map[string]string{"Content-Type": "application/json"})
}

func approvalID(body []byte) string {
	var resp struct {
		Result struct {
			StructuredContent struct {
				ApprovalID string `json:"approval_id"`
				Status     string `json:"status"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	_ = json.Unmarshal(body, &resp)
	if resp.Result.StructuredContent.Status != "pending_approval" {
		return ""
	}
	return resp.Result.StructuredContent.ApprovalID
}

// mcpYAML builds an agent config with one governed MCP listener. When
// slackBase is non-empty the Slack approval block points at the mock
// Slack Web API.
func mcpYAML(listenPort int, upstream, slackBase string) string {
	slack := ""
	if slackBase != "" {
		slack = fmt.Sprintf(`
      slack:
        botToken: {env: PROOF_SLACK_BOT_TOKEN}
        signingSecret: {env: PROOF_SLACK_SIGNING_SECRET}
        channel: C000PROOF
        approverUserIds: [U000APPROVER]
        apiBaseUrl: %s`, slackBase)
	}
	return fmt.Sprintf(`identity:
  orgId: org-proof
  agentId: agent-proof-1
agent:
  mcpListeners:
    - name: proof-tools
      listen: "127.0.0.1:%d"
      upstream: %s
      approverToken: {env: PROOF_APPROVER_TOKEN}
      approvalTtl: 5m
      defaultAction: block
      analyzer:
        holdAt: 50
        blockAt: 95
      callers:
        - name: proof-caller
          token: {env: PROOF_CALLER_TOKEN}
      tools:
        - name: "read_*"
          action: allow
        - name: "export_*"
          action: hold
        - name: "delete_*"
          action: block
      masking:
        entities: [EMAIL_ADDRESS, US_SSN, PHONE_NUMBER]
        fields: [ssn]%s
observability:
  logLevel: info
`, listenPort, upstream, slack)
}

const (
	proofCallerToken   = "proof-caller-token-0123456789"
	proofApproverToken = "proof-approver-token-0123456789"
)

func mcpEnv() map[string]string {
	return map[string]string{
		"PROOF_CALLER_TOKEN":   proofCallerToken,
		"PROOF_APPROVER_TOKEN": proofApproverToken,
	}
}

// runMCP proves the MCP lane against a fixture upstream: masked read,
// blocked tool hidden and refused, held export runs only after local
// approval plus one identical retry.
func runMCP(bin string) error {
	up, err := startMockMCP()
	if err != nil {
		return err
	}
	defer up.close()
	port, err := freePort()
	if err != nil {
		return err
	}
	ag, err := startAgent(bin, mcpYAML(port, up.url, ""), mcpEnv())
	if err != nil {
		return err
	}
	defer ag.stop()
	base := "http://" + addr(port)
	if err := ag.waitHTTP(base + "/_curlix/healthz"); err != nil {
		return err
	}

	// tools/list hides the blocked tool.
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": map[string]any{},
	})
	code, resp, err := doReq(http.MethodPost, base+"/", proofCallerToken, body,
		map[string]string{"Content-Type": "application/json"})
	if err != nil {
		return err
	}
	check(code == 200 && strings.Contains(string(resp), "read_customer") &&
		!strings.Contains(string(resp), "delete_customer"),
		"mcp tools/list shows allowed tools, hides blocked delete_customer")

	// Masked read.
	code, resp, err = mcpCall(base+"/", proofCallerToken, "read_customer",
		map[string]any{"id": 1})
	if err != nil {
		return err
	}
	check(code == 200 && maskedOK(resp) && strings.Contains(string(resp), "Maya Patel"),
		"mcp read_customer returns masked email/ssn/phone, name visible")

	// Blocked tool never reaches upstream.
	_, resp, err = mcpCall(base+"/", proofCallerToken, "delete_customer",
		map[string]any{"id": 1})
	if err != nil {
		return err
	}
	check(up.count("delete_customer") == 0 && maskedOK(resp),
		"mcp delete_customer blocked, upstream untouched")

	// Held export: pending, upstream untouched, approval alone does not
	// run it, changed retry is held again, identical retry runs once.
	_, resp, err = mcpCall(base+"/", proofCallerToken, "export_customers",
		map[string]any{"format": "csv"})
	if err != nil {
		return err
	}
	id := approvalID(resp)
	check(id != "" && up.count("export_customers") == 0,
		"mcp export_customers held pending_approval, upstream untouched")
	if id == "" {
		return fmt.Errorf("no approval id in held response: %s", resp)
	}
	code, _, err = doReq(http.MethodPost,
		base+"/_curlix/approvals/"+id+"/approve", proofApproverToken, nil, nil)
	if err != nil {
		return err
	}
	check(code == 200 && up.count("export_customers") == 0,
		"mcp approval arms one retry, does not execute the call")
	_, resp, err = mcpCall(base+"/", proofCallerToken, "export_customers",
		map[string]any{"format": "json"})
	if err != nil {
		return err
	}
	check(approvalID(resp) != "" && up.count("export_customers") == 0,
		"mcp changed retry is a new call, held again")
	_, resp, err = mcpCall(base+"/", proofCallerToken, "export_customers",
		map[string]any{"format": "csv"})
	if err != nil {
		return err
	}
	check(up.count("export_customers") == 1 && maskedOK(resp),
		"mcp identical retry runs exactly once, response masked")

	// Plus-one: a risky allow-listed call is held by the analyzer
	// floor; approval arms one exact-call permit only.
	risky := map[string]any{"query": "DELETE FROM customers", "scope": "all"}
	_, resp, err = mcpCall(base+"/", proofCallerToken, "read_customer", risky)
	if err != nil {
		return err
	}
	id = approvalID(resp)
	check(id != "" && strings.Contains(string(resp), "risk_score") &&
		up.count("read_customer") == 1,
		"mcp risky allowed call held by risk score, upstream untouched")
	if id == "" {
		return fmt.Errorf("no approval id in risk-held response: %s", resp)
	}
	code, _, err = doReq(http.MethodPost,
		base+"/_curlix/approvals/"+id+"/approve", proofApproverToken, nil, nil)
	if err != nil {
		return err
	}
	check(code == 200 && up.count("read_customer") == 1,
		"mcp risk approval arms permit, does not execute")
	_, resp, err = mcpCall(base+"/", proofCallerToken, "read_customer",
		map[string]any{"query": "DELETE FROM orders", "scope": "all"})
	if err != nil {
		return err
	}
	check(approvalID(resp) != "" && up.count("read_customer") == 1,
		"mcp changed risky retry held again, permit not spent")
	_, resp, err = mcpCall(base+"/", proofCallerToken, "read_customer", risky)
	if err != nil {
		return err
	}
	check(up.count("read_customer") == 2 && maskedOK(resp),
		"mcp identical risky retry runs once under permit, masked")
	_, resp, err = mcpCall(base+"/", proofCallerToken, "read_customer", risky)
	if err != nil {
		return err
	}
	check(approvalID(resp) != "" && up.count("read_customer") == 2,
		"mcp permit replay held again, exactly one execution")
	return nil
}

// --- Slack approval harness ----------------------------------------------

// mockSlack is a fixture Slack Web API: it records chat.postMessage
// calls so the harness can extract the approval button value and then
// deliver a correctly signed block_actions callback, exactly as Slack
// would. No real workspace is contacted.
type mockSlack struct {
	mu     sync.Mutex
	posted []map[string]any
	srv    *http.Server
	url    string
}

func startMockSlack() (*mockSlack, error) {
	m := &mockSlack{}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/chat.postMessage", func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		m.mu.Lock()
		m.posted = append(m.posted, payload)
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"ts":"1700000000.000100"}`))
	})
	m.srv = &http.Server{Addr: addr(port), Handler: mux}
	m.url = "http://" + addr(port)
	go func() { _ = m.srv.ListenAndServe() }()
	return m, nil
}

func (m *mockSlack) lastPost() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.posted) == 0 {
		return nil
	}
	return m.posted[len(m.posted)-1]
}

func (m *mockSlack) close() { _ = m.srv.Close() }

// buttonValue extracts the approval id carried by the Approve button.
func buttonValue(post map[string]any) string {
	blocks, _ := post["blocks"].([]any)
	for _, b := range blocks {
		block, _ := b.(map[string]any)
		elements, _ := block["elements"].([]any)
		for _, e := range elements {
			el, _ := e.(map[string]any)
			if el["action_id"] == "curlix_approve" {
				v, _ := el["value"].(string)
				return v
			}
		}
	}
	return ""
}

// slackCallback delivers a signed block_actions callback the way Slack
// does: form-encoded payload, v0 HMAC signature over the raw body.
func slackCallback(base, secret, userID, actionID, approvalID string) (int, []byte, error) {
	payload, _ := json.Marshal(map[string]any{
		"type": "block_actions",
		"user": map[string]any{"id": userID},
		"actions": []any{map[string]any{
			"action_id": actionID, "value": approvalID,
		}},
	})
	form := url.Values{"payload": {string(payload)}}.Encode()
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + ts + ":" + form))
	sig := "v0=" + hex.EncodeToString(mac.Sum(nil))
	return doReq(http.MethodPost, base+"/_curlix/slack/callback", "",
		[]byte(form), map[string]string{
			"Content-Type":              "application/x-www-form-urlencoded",
			"X-Slack-Request-Timestamp": ts,
			"X-Slack-Signature":         sig,
		})
}

func runSlack(bin string) error {
	up, err := startMockMCP()
	if err != nil {
		return err
	}
	defer up.close()
	slack, err := startMockSlack()
	if err != nil {
		return err
	}
	defer slack.close()
	port, err := freePort()
	if err != nil {
		return err
	}
	const signingSecret = "proof-slack-signing-secret"
	env := mcpEnv()
	env["PROOF_SLACK_BOT_TOKEN"] = "xoxb-proof-fixture-token"
	env["PROOF_SLACK_SIGNING_SECRET"] = signingSecret
	ag, err := startAgent(bin, mcpYAML(port, up.url, slack.url), env)
	if err != nil {
		return err
	}
	defer ag.stop()
	base := "http://" + addr(port)
	if err := ag.waitHTTP(base + "/_curlix/healthz"); err != nil {
		return err
	}

	// Held call posts to the (mock) Slack channel, arguments absent.
	_, resp, err := mcpCall(base+"/", proofCallerToken, "export_customers",
		map[string]any{"format": "csv", "note": seedEmail})
	if err != nil {
		return err
	}
	id := approvalID(resp)
	post := slack.lastPost()
	postJSON, _ := json.Marshal(post)
	check(id != "" && post != nil && buttonValue(post) == id &&
		!strings.Contains(string(postJSON), seedEmail) &&
		up.count("export_customers") == 0,
		"slack held call posted with Approve/Reject buttons, no arguments, upstream untouched")
	if id == "" {
		return fmt.Errorf("no approval id in held response: %s", resp)
	}

	// A signed callback from a non-allowlisted user decides nothing.
	code, _, err := slackCallback(base, signingSecret, "U000INTRUDER",
		"curlix_approve", id)
	if err != nil {
		return err
	}
	check(code == http.StatusForbidden,
		"slack signed callback from non-allowlisted user refused (%d)", code)

	// A callback signed with the wrong secret is refused.
	code, _, err = slackCallback(base, "wrong-secret", "U000APPROVER",
		"curlix_approve", id)
	if err != nil {
		return err
	}
	check(code == http.StatusUnauthorized,
		"slack callback with bad signature refused (%d)", code)

	// The allowlisted approver approves; the call still has not run.
	code, _, err = slackCallback(base, signingSecret, "U000APPROVER",
		"curlix_approve", id)
	if err != nil {
		return err
	}
	check(code == 200 && up.count("export_customers") == 0,
		"slack allowlisted approval arms one retry, does not execute")

	// A second click conflicts and changes nothing.
	code, _, err = slackCallback(base, signingSecret, "U000APPROVER",
		"curlix_approve", id)
	if err != nil {
		return err
	}
	check(code == http.StatusConflict,
		"slack second click conflicts (%d)", code)

	// Identical retry runs once, masked.
	_, resp, err = mcpCall(base+"/", proofCallerToken, "export_customers",
		map[string]any{"format": "csv", "note": seedEmail})
	if err != nil {
		return err
	}
	check(up.count("export_customers") == 1 && maskedOK(resp),
		"slack identical retry after approval runs exactly once, masked")
	return nil
}

// --- IdP harness: OIDC + SAML + SCIM -------------------------------------

// oidcFixture is a local OIDC provider: discovery document, JWKS, and
// RS256 token minting. It stands in for a real identity provider; the
// agent verifies against it exactly as it would against a vendor IdP.
type oidcFixture struct {
	key    *rsa.PrivateKey
	issuer string
	srv    *http.Server
}

func startOIDC() (*oidcFixture, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	f := &oidcFixture{key: key, issuer: "http://" + addr(port)}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration",
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   f.issuer,
				"jwks_uri": f.issuer + "/jwks",
			})
		})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		pub := key.Public().(*rsa.PublicKey)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{
			map[string]any{
				"kty": "RSA", "kid": "proof-key-1", "alg": "RS256", "use": "sig",
				"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(
					big.NewInt(int64(pub.E)).Bytes()),
			},
		}})
	})
	f.srv = &http.Server{Addr: addr(port), Handler: mux}
	go func() { _ = f.srv.ListenAndServe() }()
	return f, nil
}

func (f *oidcFixture) token(subject string, groups []string, exp time.Time) (string, error) {
	header, _ := json.Marshal(map[string]any{
		"alg": "RS256", "kid": "proof-key-1", "typ": "JWT",
	})
	claims, _ := json.Marshal(map[string]any{
		"iss": f.issuer, "sub": subject, "aud": "curlix-proof",
		"exp": exp.Unix(), "iat": time.Now().Unix(), "groups": groups,
	})
	input := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (f *oidcFixture) close() { _ = f.srv.Close() }

// samlFixture signs SAML responses the way an IdP does: enveloped
// signature over the assertion, exclusive canonicalization form
// written by hand so the digest is over known bytes.
type samlFixture struct {
	key     *rsa.PrivateKey
	certPEM string
	cert    *x509.Certificate
}

func newSAMLFixture() (*samlFixture, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "idp.proof.local"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &samlFixture{
		key:  key,
		cert: cert,
		certPEM: string(pem.EncodeToMemory(
			&pem.Block{Type: "CERTIFICATE", Bytes: der})),
	}, nil
}

const (
	samlAssertionNS = "urn:oasis:names:tc:SAML:2.0:assertion"
	samlProtocolNS  = "urn:oasis:names:tc:SAML:2.0:protocol"
	xmlDSigNS       = "http://www.w3.org/2000/09/xmldsig#"
	excC14N         = "http://www.w3.org/2001/10/xml-exc-c14n#"
	envelopedSig    = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	bearerConfirm   = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
	statusSuccess   = "urn:oasis:names:tc:SAML:2.0:status:Success"
)

// response builds a signed SAMLResponse for the given ACS/entity ids.
func (f *samlFixture) response(assertionID, subject, group, entityID, acsURL string) (string, error) {
	now := time.Now().UTC()
	ts := func(t time.Time) string { return t.Format("2006-01-02T15:04:05Z") }
	body := `<saml:Issuer>https://idp.proof.local</saml:Issuer>` +
		`<saml:Subject><saml:NameID>` + subject + `</saml:NameID>` +
		`<saml:SubjectConfirmation Method="` + bearerConfirm + `">` +
		`<saml:SubjectConfirmationData NotOnOrAfter="` + ts(now.Add(5*time.Minute)) +
		`" Recipient="` + acsURL + `"></saml:SubjectConfirmationData>` +
		`</saml:SubjectConfirmation></saml:Subject>` +
		`<saml:Conditions NotBefore="` + ts(now.Add(-5*time.Minute)) +
		`" NotOnOrAfter="` + ts(now.Add(5*time.Minute)) + `">` +
		`<saml:AudienceRestriction><saml:Audience>` + entityID + `</saml:Audience>` +
		`</saml:AudienceRestriction></saml:Conditions>` +
		`<saml:AttributeStatement><saml:Attribute Name="groups">` +
		`<saml:AttributeValue>` + group + `</saml:AttributeValue></saml:Attribute>` +
		`</saml:AttributeStatement>`
	open := `<saml:Assertion xmlns:saml="` + samlAssertionNS + `" ID="` + assertionID +
		`" IssueInstant="` + ts(now) + `" Version="2.0">`
	canonical := open + body + `</saml:Assertion>`
	digest := sha256.Sum256([]byte(canonical))
	signedInfo := `<ds:SignedInfo xmlns:ds="` + xmlDSigNS + `">` +
		`<ds:CanonicalizationMethod Algorithm="` + excC14N + `"></ds:CanonicalizationMethod>` +
		`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>` +
		`<ds:Reference URI="#` + assertionID + `"><ds:Transforms>` +
		`<ds:Transform Algorithm="` + envelopedSig + `"></ds:Transform>` +
		`<ds:Transform Algorithm="` + excC14N + `"></ds:Transform></ds:Transforms>` +
		`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>` +
		`<ds:DigestValue>` + base64.StdEncoding.EncodeToString(digest[:]) +
		`</ds:DigestValue></ds:Reference></ds:SignedInfo>`
	sigHash := sha256.Sum256([]byte(signedInfo))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sigHash[:])
	if err != nil {
		return "", err
	}
	signature := `<ds:Signature xmlns:ds="` + xmlDSigNS + `">` +
		strings.Replace(signedInfo, ` xmlns:ds="`+xmlDSigNS+`"`, "", 1) +
		`<ds:SignatureValue>` + base64.StdEncoding.EncodeToString(sig) +
		`</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` +
		base64.StdEncoding.EncodeToString(f.cert.Raw) +
		`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>`
	issuerEnd := strings.Index(body, "</saml:Issuer>") + len("</saml:Issuer>")
	signed := open + body[:issuerEnd] + signature + body[issuerEnd:] + `</saml:Assertion>`
	resp := `<?xml version="1.0" encoding="UTF-8"?>` +
		`<samlp:Response xmlns:samlp="` + samlProtocolNS + `" xmlns:saml="` + samlAssertionNS +
		`" ID="_r` + assertionID + `" Version="2.0" IssueInstant="` + ts(now) +
		`" Destination="` + acsURL + `">` +
		`<saml:Issuer>https://idp.proof.local</saml:Issuer>` +
		`<samlp:Status><samlp:StatusCode Value="` + statusSuccess + `"/></samlp:Status>` +
		signed + `</samlp:Response>`
	return base64.StdEncoding.EncodeToString([]byte(resp)), nil
}

func runIdP(bin string) error {
	oidc, err := startOIDC()
	if err != nil {
		return err
	}
	defer oidc.close()
	saml, err := newSAMLFixture()
	if err != nil {
		return err
	}

	// Fixture HTTP upstream behind an OIDC-guarded HTTP listener.
	upPort, err := freePort()
	if err != nil {
		return err
	}
	upMux := http.NewServeMux()
	upMux.HandleFunc("/customers", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"Maya Patel","email":"` + seedEmail +
			`","ssn":"` + seedSSN + `"}`))
	})
	upSrv := &http.Server{Addr: addr(upPort), Handler: upMux}
	go func() { _ = upSrv.ListenAndServe() }()
	defer upSrv.Close()

	httpPort, err := freePort()
	if err != nil {
		return err
	}
	authPort, err := freePort()
	if err != nil {
		return err
	}
	entityID := "http://" + addr(authPort) + "/saml"
	acsURL := "http://" + addr(authPort) + "/saml/acs"

	// The pinned IdP cert is a public PEM file next to the config; the
	// harness writes it into a temp dir the config references.
	certDir, err := os.MkdirTemp("", "curlix-proof-idp-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(certDir)
	certPath := filepath.Join(certDir, "idp-signing.pem")
	if err := os.WriteFile(certPath, []byte(saml.certPEM), 0o644); err != nil {
		return err
	}

	yaml := fmt.Sprintf(`identity:
  orgId: org-proof
  agentId: agent-proof-1
agent:
  httpListeners:
    - name: proof-api
      listen: "127.0.0.1:%d"
      upstream: http://127.0.0.1:%d
      callers:
        - name: oidc-caller
          oidc:
            issuer: %s
            audience: curlix-proof
            groups: [admins]
            allowInsecureHttp: true
          safetyRules:
            readOnly: true
      masking:
        entities: [EMAIL_ADDRESS, US_SSN]
        fields: [ssn]
  auth:
    listen: "127.0.0.1:%d"
    saml:
      entityId: %s
      acsUrl: %s
      idpEntityId: https://idp.proof.local
      idpSsoUrl: https://idp.proof.local/sso
      idpCertFile: %s
      groups: [admins]
      allowInsecureHttp: true
    scim:
      token: {env: PROOF_SCIM_TOKEN}
observability:
  logLevel: info
`, httpPort, upPort, oidc.issuer, authPort, entityID, acsURL, certPath)

	const scimToken = "proof-scim-token-0123456789"
	ag, err := startAgent(bin, yaml, map[string]string{
		"PROOF_SCIM_TOKEN": scimToken,
	})
	if err != nil {
		return err
	}
	defer ag.stop()
	apiBase := "http://" + addr(httpPort)
	authBase := "http://" + addr(authPort)
	if err := ag.waitHTTP(authBase + "/healthz"); err != nil {
		return err
	}

	// OIDC: admin-group token reads masked data; wrong group and
	// expired tokens are refused before the upstream.
	adminTok, err := oidc.token("user-admin", []string{"admins"},
		time.Now().Add(5*time.Minute))
	if err != nil {
		return err
	}
	code, resp, err := doReq(http.MethodGet, apiBase+"/customers", adminTok, nil, nil)
	if err != nil {
		return err
	}
	check(code == 200 && maskedOK(resp),
		"oidc admin-group token accepted, response masked")
	viewerTok, err := oidc.token("user-viewer", []string{"viewers"},
		time.Now().Add(5*time.Minute))
	if err != nil {
		return err
	}
	code, _, err = doReq(http.MethodGet, apiBase+"/customers", viewerTok, nil, nil)
	if err != nil {
		return err
	}
	check(code == http.StatusUnauthorized,
		"oidc token without required group refused (%d)", code)
	expiredTok, err := oidc.token("user-admin", []string{"admins"},
		time.Now().Add(-time.Minute))
	if err != nil {
		return err
	}
	code, _, err = doReq(http.MethodGet, apiBase+"/customers", expiredTok, nil, nil)
	if err != nil {
		return err
	}
	check(code == http.StatusUnauthorized,
		"oidc expired token refused (%d)", code)

	// SCIM: provision a user + group; unauthenticated SCIM is refused.
	code, _, err = doReq(http.MethodGet, authBase+"/scim/v2/Users", "", nil, nil)
	if err != nil {
		return err
	}
	check(code == http.StatusUnauthorized,
		"scim without bearer token refused (%d)", code)
	userBody, _ := json.Marshal(map[string]any{
		"userName": "maya.patel", "externalId": "user-maya", "active": true,
	})
	code, resp, err = doReq(http.MethodPost, authBase+"/scim/v2/Users",
		scimToken, userBody, map[string]string{"Content-Type": "application/scim+json"})
	if err != nil {
		return err
	}
	var scimUser struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(resp, &scimUser)
	check(code == http.StatusCreated && scimUser.ID != "",
		"scim user provisioned (%d)", code)
	groupBody, _ := json.Marshal(map[string]any{
		"displayName": "admins",
		"members":     []any{map[string]any{"value": scimUser.ID}},
	})
	code, _, err = doReq(http.MethodPost, authBase+"/scim/v2/Groups",
		scimToken, groupBody, map[string]string{"Content-Type": "application/scim+json"})
	if err != nil {
		return err
	}
	check(code == http.StatusCreated, "scim group provisioned with member (%d)", code)

	// SAML: signed assertion for the provisioned subject logs in;
	// replay of the same assertion and a wrong-group assertion fail.
	assertion, err := saml.response("_proof1", "user-maya", "admins", entityID, acsURL)
	if err != nil {
		return err
	}
	form := url.Values{"SAMLResponse": {assertion}}.Encode()
	code, resp, err = doReq(http.MethodPost, acsURL, "", []byte(form),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if err != nil {
		return err
	}
	check(code == 200 && strings.Contains(string(resp), "user-maya"),
		"saml signed assertion accepted, subject surfaced (%d)", code)
	code, _, err = doReq(http.MethodPost, acsURL, "", []byte(form),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if err != nil {
		return err
	}
	check(code != 200, "saml assertion replay refused (%d)", code)
	viewerAssertion, err := saml.response("_proof2", "user-viewer", "viewers",
		entityID, acsURL)
	if err != nil {
		return err
	}
	form = url.Values{"SAMLResponse": {viewerAssertion}}.Encode()
	code, _, err = doReq(http.MethodPost, acsURL, "", []byte(form),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if err != nil {
		return err
	}
	check(code != 200, "saml assertion without required group refused (%d)", code)
	return nil
}

// --- gRPC harness ---------------------------------------------------------

// rawCodec passes protobuf bytes through untouched, so the harness can
// speak to the generic proxy without a compiled service descriptor —
// the same schema-free shape the proxy itself uses.
type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("rawCodec: want []byte, got %T", v)
	}
	return b, nil
}

func (rawCodec) Unmarshal(data []byte, v any) error {
	p, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("rawCodec: want *[]byte, got %T", v)
	}
	*p = append((*p)[:0], data...)
	return nil
}

func (rawCodec) Name() string { return "proto" }

// protoString builds a protobuf length-delimited string field.
func protoString(field int, s string) []byte {
	out := []byte{byte(field<<3 | 2), byte(len(s))}
	return append(out, s...)
}

type grpcUpstream struct {
	mu    sync.Mutex
	calls []string
}

func (u *grpcUpstream) handler(_ any, stream grpc.ServerStream) error {
	method, _ := grpc.MethodFromServerStream(stream)
	var req []byte
	if err := stream.RecvMsg(&req); err != nil {
		return err
	}
	u.mu.Lock()
	u.calls = append(u.calls, method)
	u.mu.Unlock()
	// field 1: name, field 2: email, field 3: ssn (redacted by number).
	resp := append(protoString(1, "Maya Patel"), protoString(2, seedEmail)...)
	resp = append(resp, protoString(3, seedSSN)...)
	return stream.SendMsg(resp)
}

func (u *grpcUpstream) count(method string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	n := 0
	for _, c := range u.calls {
		if c == method {
			n++
		}
	}
	return n
}

func runGRPC(bin string) error {
	up := &grpcUpstream{}
	upPort, err := freePort()
	if err != nil {
		return err
	}
	lis, err := net.Listen("tcp", addr(upPort))
	if err != nil {
		return err
	}
	upSrv := grpc.NewServer(
		grpc.UnknownServiceHandler(up.handler),
		grpc.ForceServerCodec(rawCodec{}),
	)
	go func() { _ = upSrv.Serve(lis) }()
	defer upSrv.Stop()

	listenPort, err := freePort()
	if err != nil {
		return err
	}
	approverPort, err := freePort()
	if err != nil {
		return err
	}
	yaml := fmt.Sprintf(`identity:
  orgId: org-proof
  agentId: agent-proof-1
agent:
  grpcListeners:
    - name: proof-grpc
      listen: "127.0.0.1:%d"
      upstream: 127.0.0.1:%d
      approverToken: {env: PROOF_APPROVER_TOKEN}
      approverListen: "127.0.0.1:%d"
      approvalTtl: 5m
      callers:
        - name: reader
          token: {env: PROOF_CALLER_TOKEN}
          safetyRules:
            readOnly: true
        - name: writer
          token: {env: PROOF_WRITER_TOKEN}
          safetyRules:
            writeAction: hold
      masking:
        entities: [EMAIL_ADDRESS, US_SSN]
        fields: [3]
observability:
  logLevel: info
`, listenPort, upPort, approverPort)
	const writerToken = "proof-writer-token-0123456789"
	ag, err := startAgent(bin, yaml, map[string]string{
		"PROOF_CALLER_TOKEN":   proofCallerToken,
		"PROOF_WRITER_TOKEN":   writerToken,
		"PROOF_APPROVER_TOKEN": proofApproverToken,
	})
	if err != nil {
		return err
	}
	defer ag.stop()
	approverBase := "http://" + addr(approverPort)
	if err := ag.waitHTTP(approverBase + "/_curlix/statements"); err != nil {
		return err
	}

	conn, err := grpc.NewClient(addr(listenPort),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(rawCodec{})))
	if err != nil {
		return err
	}
	defer conn.Close()

	call := func(token, method string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		ctx = metadata.AppendToOutgoingContext(ctx,
			"authorization", "Bearer "+token)
		var resp []byte
		err := conn.Invoke(ctx, method, protoString(1, "1"), &resp)
		return resp, err
	}

	// Masked read.
	resp, err := call(proofCallerToken, "/proof.Customers/GetCustomer")
	if err != nil {
		return fmt.Errorf("grpc read: %w", err)
	}
	check(maskedOK(resp) && strings.Contains(string(resp), "Maya Patel"),
		"grpc GetCustomer returns masked email, field 3 redacted, name visible")

	// Read-only caller write is blocked, upstream untouched.
	_, err = call(proofCallerToken, "/proof.Customers/DeleteCustomer")
	check(status.Code(err) == codes.PermissionDenied &&
		up.count("/proof.Customers/DeleteCustomer") == 0,
		"grpc read-only caller DeleteCustomer blocked (%v)", status.Code(err))

	// Unknown token is unauthenticated, upstream untouched.
	before := up.count("/proof.Customers/GetCustomer")
	_, err = call("proof-unknown-token-0123456789", "/proof.Customers/GetCustomer")
	check(status.Code(err) == codes.Unauthenticated &&
		up.count("/proof.Customers/GetCustomer") == before,
		"grpc unknown caller token refused (%v)", status.Code(err))

	// Held write: the RPC waits; approve via the approver API, then it
	// completes masked and the upstream saw it exactly once.
	type result struct {
		resp []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		r, e := call(writerToken, "/proof.Customers/UpdateCustomer")
		done <- result{r, e}
	}()
	var pendingID string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && pendingID == "" {
		code, body, err := doReq(http.MethodGet,
			approverBase+"/_curlix/statements", proofApproverToken, nil, nil)
		if err == nil && code == 200 {
			var list struct {
				Pending []struct {
					ID string `json:"approval_id"`
				} `json:"pending"`
			}
			if json.Unmarshal(body, &list) == nil && len(list.Pending) > 0 {
				pendingID = list.Pending[0].ID
			}
		}
		if pendingID == "" {
			time.Sleep(100 * time.Millisecond)
		}
	}
	check(pendingID != "" && up.count("/proof.Customers/UpdateCustomer") == 0,
		"grpc UpdateCustomer held for approval, upstream untouched")
	if pendingID == "" {
		return fmt.Errorf("held grpc call never appeared in approver API")
	}
	code, _, err := doReq(http.MethodPost,
		approverBase+"/_curlix/statements/"+pendingID+"/approve",
		proofApproverToken, nil, nil)
	if err != nil {
		return err
	}
	res := <-done
	check(code == 200 && res.err == nil && maskedOK(res.resp) &&
		up.count("/proof.Customers/UpdateCustomer") == 1,
		"grpc approved write completes once, response masked")
	return nil
}

// --- Teams harness: mock Bot Framework connector + callback JWTs ---------

// mockTeams stands in for the Bot Framework connector and token
// endpoints plus the JWKS the agent verifies callback JWTs against.
// It records posted approval cards; nothing contacts a real tenant.
type mockTeams struct {
	mu     sync.Mutex
	posted []map[string]any
	paths  []string
	key    *rsa.PrivateKey
	issuer string
	srv    *http.Server
	url    string
}

func startMockTeams() (*mockTeams, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	m := &mockTeams{key: key, issuer: "http://" + addr(port)}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "proof-teams-access-token", "expires_in": 3600,
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		pub := key.Public().(*rsa.PublicKey)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{
			map[string]any{
				"kty": "RSA", "kid": "proof-teams-key-1", "alg": "RS256", "use": "sig",
				"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
			},
		}})
	})
	mux.HandleFunc("/v3/conversations/", func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		m.mu.Lock()
		m.posted = append(m.posted, payload)
		m.paths = append(m.paths, r.URL.Path)
		m.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"proof-activity-1"}`))
	})
	m.srv = &http.Server{Addr: addr(port), Handler: mux}
	m.url = m.issuer
	go func() { _ = m.srv.ListenAndServe() }()
	return m, nil
}

func (m *mockTeams) lastPost() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.posted) == 0 {
		return nil
	}
	return m.posted[len(m.posted)-1]
}

func (m *mockTeams) close() { _ = m.srv.Close() }

// jwt mints a Bot Framework-style callback token for the proof bot app.
func (m *mockTeams) jwt(exp time.Time) (string, error) {
	header, _ := json.Marshal(map[string]any{
		"alg": "RS256", "kid": "proof-teams-key-1", "typ": "JWT",
	})
	claims, _ := json.Marshal(map[string]any{
		"iss": m.issuer, "aud": "proof-teams-app-id", "sub": "bot",
		"exp": exp.Unix(), "iat": time.Now().Unix(),
	})
	input := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// teamsCallback delivers an Action.Submit activity the way the Bot
// Framework channel does: JSON activity, Bearer JWT for the bot app.
func teamsCallback(base, token, action, approvalID, userID string) (int, []byte, error) {
	body, _ := json.Marshal(map[string]any{
		"type": "message", "channelId": "msteams",
		"from":  map[string]any{"id": userID},
		"value": map[string]any{"curlix_action": action, "approval_id": approvalID},
	})
	return doReq(http.MethodPost, base+"/_curlix/teams/callback", token, body,
		map[string]string{"Content-Type": "application/json"})
}

func runTeams(bin string) error {
	up, err := startMockMCP()
	if err != nil {
		return err
	}
	defer up.close()
	teams, err := startMockTeams()
	if err != nil {
		return err
	}
	defer teams.close()
	port, err := freePort()
	if err != nil {
		return err
	}
	yaml := strings.Replace(mcpYAML(port, up.url, ""), "        fields: [ssn]",
		fmt.Sprintf(`        fields: [ssn]
      teams:
        appId: proof-teams-app-id
        appPassword: {env: PROOF_TEAMS_APP_PASSWORD}
        serviceUrl: %s
        conversationId: proof-conversation
        approverIds: ["29:proof-approver"]
        tokenUrl: %s/token
        issuer: %s
        jwksUrl: %s/keys`, teams.url, teams.url, teams.url, teams.url), 1)
	env := mcpEnv()
	env["PROOF_TEAMS_APP_PASSWORD"] = "proof-teams-app-password-0123456789"
	ag, err := startAgent(bin, yaml, env)
	if err != nil {
		return err
	}
	defer ag.stop()
	base := "http://" + addr(port)
	if err := ag.waitHTTP(base + "/_curlix/healthz"); err != nil {
		return err
	}

	// Held call posts an approval card, arguments absent.
	_, resp, err := mcpCall(base+"/", proofCallerToken, "export_customers",
		map[string]any{"format": "csv", "note": seedEmail})
	if err != nil {
		return err
	}
	id := approvalID(resp)
	post := teams.lastPost()
	postJSON, _ := json.Marshal(post)
	check(id != "" && post != nil &&
		strings.Contains(string(postJSON), "Approve exact call") &&
		strings.Contains(string(postJSON), id) &&
		!strings.Contains(string(postJSON), seedEmail) &&
		up.count("export_customers") == 0,
		"teams held call posted approval card, no arguments, upstream untouched")
	if id == "" {
		return fmt.Errorf("no approval id in held response: %s", resp)
	}
	token, err := teams.jwt(time.Now().Add(time.Hour))
	if err != nil {
		return err
	}

	// A verified callback from a non-allowlisted user decides nothing.
	code, _, err := teamsCallback(base, token, "approve", id, "29:intruder")
	if err != nil {
		return err
	}
	check(code == http.StatusForbidden,
		"teams callback from non-allowlisted user refused (%d)", code)

	// A callback without a valid Bot Framework JWT is refused.
	code, _, err = teamsCallback(base, "not-a-jwt", "approve", id, "29:proof-approver")
	if err != nil {
		return err
	}
	check(code == http.StatusUnauthorized,
		"teams callback with invalid JWT refused (%d)", code)

	// The allowlisted approver approves; the call still has not run.
	code, _, err = teamsCallback(base, token, "approve", id, "29:proof-approver")
	if err != nil {
		return err
	}
	check(code == 200 && up.count("export_customers") == 0,
		"teams allowlisted approval arms one retry, does not execute")

	// A second click conflicts and changes nothing.
	code, _, err = teamsCallback(base, token, "approve", id, "29:proof-approver")
	if err != nil {
		return err
	}
	check(code == http.StatusConflict,
		"teams second click conflicts (%d)", code)

	// Identical retry runs once, masked.
	_, resp, err = mcpCall(base+"/", proofCallerToken, "export_customers",
		map[string]any{"format": "csv", "note": seedEmail})
	if err != nil {
		return err
	}
	check(up.count("export_customers") == 1 && maskedOK(resp),
		"teams identical retry after approval runs exactly once, masked")
	return nil
}

// --- Governance harness: recording + grants on MCP and gRPC ----------------

// runGovernance proves session recording and time-bound access grants
// enforce on the MCP and gRPC listeners (not only HTTP): no grant is
// refused before the upstream, an approved grant authorizes masked
// calls, revoke refuses again, and the hash-chained recording replays
// the decisions with no payload.
func runGovernance(bin string) error {
	up, err := startMockMCP()
	if err != nil {
		return err
	}
	defer up.close()
	grpcUp := &grpcUpstream{}
	grpcUpPort, err := freePort()
	if err != nil {
		return err
	}
	lis, err := net.Listen("tcp", addr(grpcUpPort))
	if err != nil {
		return err
	}
	grpcSrv := grpc.NewServer(
		grpc.UnknownServiceHandler(grpcUp.handler),
		grpc.ForceServerCodec(rawCodec{}),
	)
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	dir, err := os.MkdirTemp("", "curlix-proof-governance-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	mcpPort, err := freePort()
	if err != nil {
		return err
	}
	grpcPort, err := freePort()
	if err != nil {
		return err
	}
	approverPort, err := freePort()
	if err != nil {
		return err
	}
	grantsPort, err := freePort()
	if err != nil {
		return err
	}
	yaml := fmt.Sprintf(`identity:
  orgId: org-proof
  agentId: agent-proof-1
agent:
  recording:
    dir: %s
  accessGrants:
    listen: "127.0.0.1:%d"
    dir: %s
    approverToken: {env: PROOF_GRANT_APPROVER_TOKEN}
    requesterToken: {env: PROOF_GRANT_REQUESTER_TOKEN}
    resources: [proof-tools, proof-grpc]
  mcpListeners:
    - name: proof-tools
      listen: "127.0.0.1:%d"
      upstream: %s
      approverToken: {env: PROOF_APPROVER_TOKEN}
      defaultAction: block
      callers:
        - name: proof-caller
          token: {env: PROOF_CALLER_TOKEN}
          requireGrant: true
      tools:
        - name: "read_*"
          action: allow
      masking:
        entities: [EMAIL_ADDRESS, US_SSN, PHONE_NUMBER]
        fields: [ssn]
  grpcListeners:
    - name: proof-grpc
      listen: "127.0.0.1:%d"
      upstream: 127.0.0.1:%d
      approverToken: {env: PROOF_APPROVER_TOKEN}
      approverListen: "127.0.0.1:%d"
      callers:
        - name: reader
          token: {env: PROOF_CALLER_TOKEN}
          requireGrant: true
          safetyRules:
            readOnly: true
      masking:
        entities: [EMAIL_ADDRESS, US_SSN]
        fields: [3]
observability:
  logLevel: info
`, filepath.Join(dir, "recording"), grantsPort, filepath.Join(dir, "grants"),
		mcpPort, up.url, grpcPort, grpcUpPort, approverPort)
	const (
		grantApprover  = "proof-grant-approver-token-0123456789"
		grantRequester = "proof-grant-requester-token-0123456789"
	)
	env := mcpEnv()
	env["PROOF_GRANT_APPROVER_TOKEN"] = grantApprover
	env["PROOF_GRANT_REQUESTER_TOKEN"] = grantRequester
	ag, err := startAgent(bin, yaml, env)
	if err != nil {
		return err
	}
	defer ag.stop()
	mcpBase := "http://" + addr(mcpPort)
	grantsBase := "http://" + addr(grantsPort)
	if err := ag.waitHTTP(mcpBase + "/_curlix/healthz"); err != nil {
		return err
	}
	if err := ag.waitHTTP(grantsBase + "/_curlix/grants"); err != nil {
		return err
	}
	conn, err := grpc.NewClient(addr(grpcPort),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(rawCodec{})))
	if err != nil {
		return err
	}
	defer conn.Close()
	grpcCall := func() ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		ctx = metadata.AppendToOutgoingContext(ctx,
			"authorization", "Bearer "+proofCallerToken)
		var resp []byte
		err := conn.Invoke(ctx, "/proof.Customers/GetCustomer",
			protoString(1, "1"), &resp)
		return resp, err
	}

	// No grant: both listeners refuse before their upstreams.
	code, _, err := mcpCall(mcpBase+"/", proofCallerToken, "read_customer",
		map[string]any{"id": 1})
	if err != nil {
		return err
	}
	check(code == http.StatusForbidden && up.count("read_customer") == 0,
		"governance mcp call without grant refused, upstream untouched (%d)", code)
	_, err = grpcCall()
	check(status.Code(err) == codes.PermissionDenied &&
		grpcUp.count("/proof.Customers/GetCustomer") == 0,
		"governance grpc call without grant refused, upstream untouched (%v)",
		status.Code(err))

	// Request and approve one grant per listener resource.
	grantIDs := map[string]string{}
	for actor, resource := range map[string]string{
		"proof-caller": "proof-tools", "reader": "proof-grpc",
	} {
		body, _ := json.Marshal(map[string]any{
			"actor": actor, "resource": resource,
			"reason": "proof", "ttl": "1h",
		})
		code, resp, err := doReq(http.MethodPost, grantsBase+"/_curlix/grants",
			grantRequester, body, map[string]string{"Content-Type": "application/json"})
		if err != nil {
			return err
		}
		var grant struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(resp, &grant)
		if code != http.StatusCreated || grant.ID == "" {
			return fmt.Errorf("grant request %s/%s: %d %s", actor, resource, code, resp)
		}
		code, resp, err = doReq(http.MethodPost,
			grantsBase+"/_curlix/grants/"+grant.ID+"/approve", grantApprover, nil, nil)
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			return fmt.Errorf("grant approve %s: %d %s", grant.ID, code, resp)
		}
		grantIDs[resource] = grant.ID
	}
	check(len(grantIDs) == 2,
		"governance grants requested and approved for mcp and grpc resources")

	// Approved grants authorize masked calls on both listeners.
	_, resp, err := mcpCall(mcpBase+"/", proofCallerToken, "read_customer",
		map[string]any{"id": 1})
	if err != nil {
		return err
	}
	check(up.count("read_customer") == 1 && maskedOK(resp),
		"governance mcp call with approved grant runs once, masked")
	grpcResp, err := grpcCall()
	if err != nil {
		return fmt.Errorf("grpc call with grant: %w", err)
	}
	check(grpcUp.count("/proof.Customers/GetCustomer") == 1 && maskedOK(grpcResp),
		"governance grpc call with approved grant runs once, masked")

	// Recording lists the MCP, gRPC-denial, and gate sessions.
	code, resp, err = doReq(http.MethodGet, grantsBase+"/_curlix/recordings",
		grantApprover, nil, nil)
	if err != nil {
		return err
	}
	check(code == http.StatusOK &&
		strings.Contains(string(resp), "mcp-proof-tools-proof-caller") &&
		strings.Contains(string(resp), "grpc-proof-grpc-reader") &&
		strings.Contains(string(resp), "statement-gate-grpc") &&
		!strings.Contains(string(resp), seedEmail),
		"governance recording lists mcp, grpc, and gate sessions, no payload")

	// Replay shows the grant denial then the allow, hash-chained.
	code, resp, err = doReq(http.MethodGet,
		grantsBase+"/_curlix/recordings/mcp-proof-tools-proof-caller",
		grantApprover, nil, nil)
	if err != nil {
		return err
	}
	denyAt := strings.Index(string(resp), "deny_no_grant")
	allowAt := strings.Index(string(resp), `"decision":"allow"`)
	check(code == http.StatusOK && denyAt >= 0 && allowAt > denyAt &&
		!strings.Contains(string(resp), seedEmail),
		"governance mcp recording replays deny_no_grant then allow, no payload")
	code, resp, err = doReq(http.MethodGet,
		grantsBase+"/_curlix/recordings/grpc-proof-grpc-reader",
		grantApprover, nil, nil)
	if err != nil {
		return err
	}
	check(code == http.StatusOK &&
		strings.Contains(string(resp), "deny_no_grant") &&
		!strings.Contains(string(resp), seedEmail),
		"governance grpc recording replays deny_no_grant, no payload")

	// Revoke refuses the MCP caller again, upstream unchanged.
	code, _, err = doReq(http.MethodPost,
		grantsBase+"/_curlix/grants/"+grantIDs["proof-tools"]+"/revoke",
		grantApprover, nil, nil)
	if err != nil {
		return err
	}
	mcpCode, _, err := mcpCall(mcpBase+"/", proofCallerToken, "read_customer",
		map[string]any{"id": 1})
	if err != nil {
		return err
	}
	check(code == http.StatusOK && mcpCode == http.StatusForbidden &&
		up.count("read_customer") == 1,
		"governance revoked grant refuses mcp call again, upstream untouched")
	return nil
}

// --- SSH harness: real OpenSSH client + server ----------------------------

// runSSH proves the governed SSH listener black-box with the real
// OpenSSH client and a real OpenSSH server (sshd) as the upstream:
// allowed exec reaches sshd, blocked exec never does, a held exec
// runs only after approver approval, a wrong caller key is refused
// at authentication, and a listener pinned to a host key the
// upstream does not hold fails closed. The upstream offers both
// RSA and Ed25519 host keys (the OpenSSH default) while the agent
// pins the Ed25519 key, so the allow case also proves the agent
// negotiates the pinned host-key algorithm instead of accepting
// whichever key type the upstream presents first.
//
// This needs ssh, sshd, and ssh-keygen on the host; it fails (does
// not skip) when they are missing, so a green run always means the
// real binaries were exercised.
func runSSH(bin string) error {
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return fmt.Errorf("ssh harness needs the OpenSSH client (ssh) on PATH: %w", err)
	}
	keygenBin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return fmt.Errorf("ssh harness needs ssh-keygen on PATH: %w", err)
	}
	sshdBin, err := exec.LookPath("sshd")
	if err != nil {
		if _, statErr := os.Stat("/usr/sbin/sshd"); statErr == nil {
			sshdBin = "/usr/sbin/sshd"
		} else {
			return fmt.Errorf("ssh harness needs the OpenSSH server (sshd) on PATH or /usr/sbin/sshd: %w", err)
		}
	}
	current, err := user.Current()
	if err != nil || current.Username == "" {
		return fmt.Errorf("ssh harness needs a current user for the sshd upstream: %v", err)
	}

	dir, err := os.MkdirTemp("", "curlix-proof-ssh-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	genKey := func(name, keyType string) (string, string, error) {
		path := filepath.Join(dir, name)
		cmd := exec.Command(keygenBin, "-t", keyType, "-N", "", "-f", path, "-q")
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", "", fmt.Errorf("ssh-keygen %s: %v: %s", name, err, out)
		}
		pub, err := os.ReadFile(path + ".pub")
		if err != nil {
			return "", "", err
		}
		return path, strings.TrimSpace(string(pub)), nil
	}
	// Upstream host keys: Ed25519 (pinned) and RSA (also offered).
	hostEdPath, hostEdPub, err := genKey("host_ed25519", "ed25519")
	if err != nil {
		return err
	}
	hostRSAPath, _, err := genKey("host_rsa", "rsa")
	if err != nil {
		return err
	}
	// A host key the upstream does not hold, for the fail-closed pin.
	_, wrongHostPub, err := genKey("host_wrong", "ed25519")
	if err != nil {
		return err
	}
	proxyHostPath, _, err := genKey("proxy_host", "ed25519")
	if err != nil {
		return err
	}
	callerPath, callerPub, err := genKey("caller", "ed25519")
	if err != nil {
		return err
	}
	wrongCallerPath, _, err := genKey("caller_wrong", "ed25519")
	if err != nil {
		return err
	}
	upstreamKeyPath, upstreamPub, err := genKey("upstream_user", "ed25519")
	if err != nil {
		return err
	}
	authorizedKeys := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authorizedKeys, []byte(upstreamPub+"\n"), 0o600); err != nil {
		return err
	}
	marker := filepath.Join(dir, "marker")
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		return err
	}
	markerHas := func(word string) bool {
		b, err := os.ReadFile(marker)
		return err == nil && strings.Contains(string(b), word)
	}

	// Real sshd upstream on loopback, public-key auth only, both
	// host keys offered.
	sshdPort, err := freePort()
	if err != nil {
		return err
	}
	sshdConfig := filepath.Join(dir, "sshd_config")
	sshdLog := filepath.Join(dir, "sshd.log")
	config := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
HostKey %s
AuthorizedKeysFile %s
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitRootLogin prohibit-password
AllowUsers %s
StrictModes no
UsePAM no
X11Forwarding no
AllowTcpForwarding no
LogLevel VERBOSE
PidFile %s
Subsystem sftp internal-sftp
`, sshdPort, hostEdPath, hostRSAPath, authorizedKeys, current.Username,
		filepath.Join(dir, "sshd.pid"))
	if err := os.WriteFile(sshdConfig, []byte(config), 0o600); err != nil {
		return err
	}
	// Linux sshd refuses to start without its privilege-separation
	// directory; create it when permitted (root/CI). macOS sshd
	// does not need it, so failure here is not fatal by itself.
	_ = os.MkdirAll("/run/sshd", 0o755)
	sshdCtx, stopSSHD := context.WithCancel(context.Background())
	sshdCmd := exec.CommandContext(sshdCtx, sshdBin, "-f", sshdConfig, "-D", "-E", sshdLog)
	if err := sshdCmd.Start(); err != nil {
		stopSSHD()
		return fmt.Errorf("start sshd: %w", err)
	}
	// Cancel before Wait in one defer: separate defers would run
	// Wait first (LIFO) and deadlock on the foreground sshd.
	defer func() { stopSSHD(); _ = sshdCmd.Wait() }()
	if err := waitTCP(addr(sshdPort), 10*time.Second); err != nil {
		log, _ := os.ReadFile(sshdLog)
		return fmt.Errorf("sshd did not come up: %v; log:\n%s", err, log)
	}

	// Agent with two SSH listeners on the same upstream: one pinned
	// to the Ed25519 host key with block/hold patterns, one pinned
	// to a host key the upstream does not hold.
	proxyPort, err := freePort()
	if err != nil {
		return err
	}
	wrongPinPort, err := freePort()
	if err != nil {
		return err
	}
	approverPort, err := freePort()
	if err != nil {
		return err
	}
	recordingDir := filepath.Join(dir, "recording")
	yaml := fmt.Sprintf(`identity:
  orgId: org-proof
  agentId: agent-proof-1
agent:
  recording:
    dir: %s
  sshListeners:
    - name: proof-ssh
      listen: "127.0.0.1:%d"
      upstream: "127.0.0.1:%d"
      upstreamUser: %s
      upstreamKeyFile: %s
      upstreamHostKey: "%s"
      hostKeyFile: %s
      callers:
        - name: alice
          authorizedKeys: ["%s"]
      blockedPatterns: ['curlix-blocked']
      holdPatterns: ['curlix-held']
      approverToken: {env: PROOF_APPROVER_TOKEN}
      approverListen: "127.0.0.1:%d"
      approvalTtl: 5m
    - name: proof-ssh-wrong-pin
      listen: "127.0.0.1:%d"
      upstream: "127.0.0.1:%d"
      upstreamUser: %s
      upstreamKeyFile: %s
      upstreamHostKey: "%s"
      hostKeyFile: %s
      callers:
        - name: alice
          authorizedKeys: ["%s"]
observability:
  logLevel: info
`, recordingDir, proxyPort, sshdPort, current.Username, upstreamKeyPath,
		hostEdPub, proxyHostPath, callerPub, approverPort,
		wrongPinPort, sshdPort, current.Username, upstreamKeyPath,
		wrongHostPub, proxyHostPath, callerPub)
	ag, err := startAgent(bin, yaml, map[string]string{
		"PROOF_APPROVER_TOKEN": proofApproverToken,
	})
	if err != nil {
		return err
	}
	defer ag.stop()
	approverBase := "http://" + addr(approverPort)
	if err := ag.waitHTTP(approverBase + "/_curlix/statements"); err != nil {
		return err
	}
	if err := waitTCP(addr(proxyPort), 10*time.Second); err != nil {
		return fmt.Errorf("ssh listener did not come up: %v; agent output:\n%s", err, ag.out.String())
	}

	sshExec := func(port int, keyPath, command string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, sshBin,
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "GlobalKnownHostsFile=/dev/null",
			"-o", "IdentitiesOnly=yes",
			"-o", "BatchMode=yes",
			"-o", "ConnectTimeout=5",
			"-o", "LogLevel=ERROR",
			"-i", keyPath,
			"-p", strconv.Itoa(port),
			"alice@127.0.0.1", command)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// Allow: real OpenSSH exec through the agent reaches sshd. The
	// upstream offers RSA first in its config; the pinned Ed25519
	// key must be the one negotiated.
	out, err := sshExec(proxyPort, callerPath, "echo curlix-allow >> "+marker)
	check(err == nil && markerHas("curlix-allow"),
		"ssh allowed exec reaches real sshd (multi-key upstream, pinned ed25519 host key) out=%q err=%v", out, err)

	// Block: refused by policy, marker untouched.
	out, err = sshExec(proxyPort, callerPath, "echo curlix-blocked >> "+marker)
	check(err != nil && !markerHas("curlix-blocked"),
		"ssh blocked exec refused, upstream untouched out=%q err=%v", out, err)

	// Hold: the exec waits; marker untouched while pending, then
	// approval lets exactly that exec run.
	type sshResult struct {
		out string
		err error
	}
	heldDone := make(chan sshResult, 1)
	go func() {
		out, err := sshExec(proxyPort, callerPath, "echo curlix-held >> "+marker)
		heldDone <- sshResult{out, err}
	}()
	var pendingID string
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && pendingID == "" {
		code, body, err := doReq(http.MethodGet,
			approverBase+"/_curlix/statements", proofApproverToken, nil, nil)
		if err == nil && code == 200 {
			var list struct {
				Pending []struct {
					ID string `json:"approval_id"`
				} `json:"pending"`
			}
			if json.Unmarshal(body, &list) == nil && len(list.Pending) > 0 {
				pendingID = list.Pending[0].ID
			}
		}
		if pendingID == "" {
			time.Sleep(100 * time.Millisecond)
		}
	}
	check(pendingID != "" && !markerHas("curlix-held"),
		"ssh held exec pending approval, upstream untouched")
	if pendingID == "" {
		return fmt.Errorf("held ssh exec never appeared in approver API; agent output:\n%s", ag.out.String())
	}
	code, _, err := doReq(http.MethodPost,
		approverBase+"/_curlix/statements/"+pendingID+"/approve",
		proofApproverToken, nil, nil)
	if err != nil {
		return err
	}
	res := <-heldDone
	check(code == 200 && res.err == nil && markerHas("curlix-held"),
		"ssh approved held exec runs once on sshd out=%q err=%v", res.out, res.err)

	// Deny-auth: a caller key the agent does not authorize is
	// refused before any upstream session.
	out, err = sshExec(proxyPort, wrongCallerPath, "echo curlix-intruder >> "+marker)
	check(err != nil && !markerHas("curlix-intruder"),
		"ssh unauthorized caller key refused, upstream untouched out=%q err=%v", out, err)

	// Wrong host-key pin: the agent must fail the upstream
	// handshake closed instead of trusting the presented key.
	out, err = sshExec(wrongPinPort, callerPath, "echo curlix-wrong-pin >> "+marker)
	check(err != nil && !markerHas("curlix-wrong-pin"),
		"ssh wrong pinned host key fails closed, upstream untouched out=%q err=%v", out, err)

	// Recording carries decisions, never command text.
	recorded := ""
	_ = filepath.Walk(recordingDir, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			if b, err := os.ReadFile(path); err == nil {
				recorded += string(b)
			}
		}
		return nil
	})
	check(recorded != "" && !strings.Contains(recorded, "curlix-blocked") &&
		!strings.Contains(recorded, "curlix-held"),
		"ssh recording present with decisions only, no command text")
	return nil
}

func waitTCP(address string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", address, time.Second)
		if err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("nothing listening at %s after %s", address, timeout)
}

// --- RDP harness: connection-request policy, black-box --------------------

// rdpConnectionRequest builds one TPKT/X.224 Connection Request
// with an mstshash routing cookie and an RDP Negotiation Request
// (MS-RDPBCGR 2.2.1.1), the cleartext phase the listener governs.
func rdpConnectionRequest(user string, protocols uint32) []byte {
	var variable []byte
	if user != "" {
		variable = append(variable, []byte("Cookie: mstshash="+user+"\r\n")...)
	}
	neg := make([]byte, 8)
	neg[0] = 0x01
	binary.LittleEndian.PutUint16(neg[2:4], 8)
	binary.LittleEndian.PutUint32(neg[4:8], protocols)
	variable = append(variable, neg...)
	body := []byte{byte(6 + len(variable)), 0xE0, 0, 0, 0, 0, 0}
	body = append(body, variable...)
	pkt := []byte{0x03, 0x00, 0, byte(4 + len(body))}
	return append(pkt, body...)
}

// runRDP proves the governed RDP listener black-box through the
// built agent against a fixture TCP upstream that records what
// reaches it: an allowed user requesting NLA (CredSSP) is proxied
// verbatim and session bytes flow both ways, while a blocked user,
// a user outside the allow list, a request without NLA, and a
// malformed handshake are all refused before the upstream. There
// is no live RDP client/server here: post-negotiation RDP is
// encrypted, so this proves connection-request policy only and
// does not claim a real RDP session.
func runRDP(bin string) error {
	// Fixture upstream: records connections and bytes, echoes a
	// fixed negotiation response, then echoes session bytes.
	var mu sync.Mutex
	upstreamConns := 0
	var upstreamBytes []byte
	upPort, err := freePort()
	if err != nil {
		return err
	}
	upLis, err := net.Listen("tcp", addr(upPort))
	if err != nil {
		return err
	}
	defer upLis.Close()
	go func() {
		for {
			conn, err := upLis.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			upstreamConns++
			mu.Unlock()
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						mu.Lock()
						upstreamBytes = append(upstreamBytes, buf[:n]...)
						mu.Unlock()
						// Echo back so the client can prove the
						// session path is proxied both ways.
						if _, werr := conn.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	upstreamState := func() (int, string) {
		mu.Lock()
		defer mu.Unlock()
		return upstreamConns, string(upstreamBytes)
	}

	listenPort, err := freePort()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "curlix-proof-rdp-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	recordingDir := filepath.Join(dir, "recording")
	yaml := fmt.Sprintf(`identity:
  orgId: org-proof
  agentId: agent-proof-1
agent:
  recording:
    dir: %s
  rdpListeners:
    - name: proof-rdp
      listen: "127.0.0.1:%d"
      upstream: "127.0.0.1:%d"
      allowedUsers: ['^alice$']
      blockedUsers: ['^mallory$']
      requireNla: true
observability:
  logLevel: info
`, recordingDir, listenPort, upPort)
	ag, err := startAgent(bin, yaml, nil)
	if err != nil {
		return err
	}
	defer ag.stop()
	if err := waitTCP(addr(listenPort), 10*time.Second); err != nil {
		return fmt.Errorf("rdp listener did not come up: %v; agent output:\n%s", err, ag.out.String())
	}

	const (
		protocolSSL    = 0x00000001
		protocolHybrid = 0x00000002 // CredSSP (NLA)
	)
	// send delivers one connection request and reads whatever comes
	// back within a short deadline. Refused requests get a closed
	// connection and no bytes.
	send := func(pkt []byte) []byte {
		conn, err := net.DialTimeout("tcp", addr(listenPort), 5*time.Second)
		if err != nil {
			return nil
		}
		defer conn.Close()
		if _, err := conn.Write(pkt); err != nil {
			return nil
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var got []byte
		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			got = append(got, buf[:n]...)
			if err != nil {
				return got
			}
		}
	}

	// Allow: alice requesting NLA is proxied verbatim; the echo
	// proves bytes flow client -> upstream -> client.
	allowPkt := rdpConnectionRequest("alice", protocolSSL|protocolHybrid)
	got := send(allowPkt)
	conns, seen := upstreamState()
	check(conns == 1 && string(got) == string(allowPkt) &&
		strings.Contains(seen, "Cookie: mstshash=alice"),
		"rdp allowed user with NLA proxied verbatim, session bytes echo both ways")

	// Blocked user (also outside the allow list): refused before
	// the upstream, nothing echoed.
	got = send(rdpConnectionRequest("mallory", protocolSSL|protocolHybrid))
	conns, seen = upstreamState()
	check(len(got) == 0 && conns == 1 && !strings.Contains(seen, "mallory"),
		"rdp blocked user refused, upstream untouched")

	// User outside the allow list: refused before the upstream.
	got = send(rdpConnectionRequest("bob", protocolSSL|protocolHybrid))
	conns, seen = upstreamState()
	check(len(got) == 0 && conns == 1 && !strings.Contains(seen, "mstshash=bob"),
		"rdp user outside allow list refused, upstream untouched")

	// Allowed user without NLA: refused before the upstream.
	got = send(rdpConnectionRequest("alice", protocolSSL))
	conns, _ = upstreamState()
	check(len(got) == 0 && conns == 1,
		"rdp request without NLA refused, upstream untouched")

	// Malformed handshake (not TPKT): strict mode refuses it
	// before the upstream.
	got = send([]byte("GET / HTTP/1.0\r\n\r\n"))
	conns, _ = upstreamState()
	check(len(got) == 0 && conns == 1,
		"rdp malformed connection request refused, upstream untouched")

	// Recording carries session metadata for the allowed session.
	recorded := ""
	_ = filepath.Walk(recordingDir, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			if b, err := os.ReadFile(path); err == nil {
				recorded += string(b)
			}
		}
		return nil
	})
	check(strings.Contains(recorded, "alice") && strings.Contains(recorded, "hybrid"),
		"rdp recording present with user and protocol metadata")
	return nil
}
