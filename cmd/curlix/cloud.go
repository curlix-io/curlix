package main

// One-binary cloud commands: `curlix login`, `curlix connect <name>`.
//
// The same binary that runs Sidecar OR Agent + Gateway also signs a human in
// to Curlix Cloud and connects them to a resource by name, so the install ->
// login -> connect path needs exactly one install:
//
//	brew install curlix-io/tap/curlix
//	curlix login
//	curlix connect my-postgres --duration 2h
//
// It talks to the existing cloud API only (no new endpoints): browser
// loopback login (RFC 8252, code exchanged server-side, token never in the
// redirect URL), resource-role list, JIT access requests, native credential
// mint, proxy-session mint, and the Kubernetes proxy-session mint. The saved session is the same
// ~/.curlix/config.json the Python CLI uses, so either binary can read a
// session the other created. Popular-8 connect dispatch: PostgreSQL, MySQL,
// MongoDB (credentials/proxy-session), Kubernetes (kubeconfig), MCP tools
// (OAuth endpoint), and SQL Server / SSH / HTTP APIs / AWS, which have no
// Curlix Cloud dispatch or credential vending yet and fail closed with the
// Sidecar listener path instead of a fake session. Advanced commands that
// only exist in the Python CLI today (query, sessions, mTLS) are not
// claimed here.

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	cloudDefaultAPIURL     = "https://api.curlix.io"
	cloudDefaultBrowserURL = "https://curlix.io"
	cloudMaxResponseBytes  = 1 << 20
)

// Seams for tests.
var (
	cloudHTTPClient        = &http.Client{Timeout: 30 * time.Second}
	cloudOpenBrowser       = openBrowserURL
	cloudSleep             = time.Sleep
	cloudNow               = time.Now
	cloudGOOS              = runtime.GOOS
	cloudExecCommand       = exec.Command
	cloudRandRead          = rand.Read
	cloudNetListen         = net.Listen
	cloudJSONMarshalIndent = json.MarshalIndent
	cloudChmod             = os.Chmod
)

func openBrowserURL(rawURL string) error {
	var cmd *exec.Cmd
	switch cloudGOOS {
	case "darwin":
		cmd = cloudExecCommand("open", rawURL)
	case "windows":
		cmd = cloudExecCommand("rundll32", "url.dll,FileProtocolHandler", rawURL)
	default:
		cmd = cloudExecCommand("xdg-open", rawURL)
	}
	return cmd.Start()
}

// --- saved session (~/.curlix/config.json, shared with the Python CLI) ---

type cloudSession struct {
	APIURL         string `json:"api_url,omitempty"`
	Token          string `json:"token,omitempty"`
	OrganizationID string `json:"organization_id,omitempty"`
	TokenExpiresAt string `json:"token_expires_at,omitempty"`
	LocalDev       bool   `json:"local_dev,omitempty"`
}

func cloudConfigDir() string {
	if dir := strings.TrimSpace(os.Getenv("CURLIX_CONFIG_DIR")); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".curlix"
	}
	return filepath.Join(home, ".curlix")
}

func cloudConfigPath() string { return filepath.Join(cloudConfigDir(), "config.json") }

func loadCloudSession() cloudSession {
	data, err := os.ReadFile(cloudConfigPath())
	if err != nil {
		return cloudSession{}
	}
	var s cloudSession
	if json.Unmarshal(data, &s) != nil {
		return cloudSession{}
	}
	return s
}

// saveCloudSession merges into the existing file (preserving keys written by
// the Python CLI, e.g. ca_bundle) and writes it owner-only.
func saveCloudSession(s cloudSession) error {
	merged := map[string]any{}
	if data, err := os.ReadFile(cloudConfigPath()); err == nil {
		_ = json.Unmarshal(data, &merged)
	}
	set := func(key, value string) {
		if value != "" {
			merged[key] = value
		} else {
			delete(merged, key)
		}
	}
	set("api_url", s.APIURL)
	set("token", s.Token)
	set("organization_id", s.OrganizationID)
	set("token_expires_at", s.TokenExpiresAt)
	if s.LocalDev {
		merged["local_dev"] = true
	} else {
		delete(merged, "local_dev")
	}
	dir := cloudConfigDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	body, err := cloudJSONMarshalIndent(merged, "", "  ")
	if err != nil {
		return err
	}
	tmp := cloudConfigPath() + ".tmp"
	if err := os.WriteFile(tmp, append(body, '\n'), 0o600); err != nil {
		return err
	}
	if err := cloudChmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, cloudConfigPath())
}

// --- URL handling ---

func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "localhost" || host == "::1" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// normalizeCloudAPIURL accepts "api.curlix.io", "localhost:8000", or a full
// URL (a pasted /api/v1 suffix is stripped). Plain http is loopback-only.
func normalizeCloudAPIURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "", fmt.Errorf("empty API URL")
	}
	if !strings.Contains(raw, "://") {
		host := strings.SplitN(raw, "/", 2)[0]
		host = strings.SplitN(host, ":", 2)[0]
		scheme := "https"
		if isLoopbackHost(host) {
			scheme = "http"
		}
		raw = scheme + "://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid API URL %q — expected e.g. %s or http://localhost:8000", raw, cloudDefaultAPIURL)
	}
	if u.User != nil {
		return "", fmt.Errorf("invalid API URL %q — credentials in the URL are not allowed", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return "", fmt.Errorf("invalid API URL %q — http is only allowed for loopback; use https", raw)
		}
	default:
		return "", fmt.Errorf("invalid API URL %q — expected https", raw)
	}
	u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/api/v1")
	u.RawQuery, u.Fragment = "", ""
	return strings.TrimRight(u.String(), "/"), nil
}

func cloudBrowserBase(apiURL string) string {
	if apiURL == cloudDefaultAPIURL {
		return cloudDefaultBrowserURL
	}
	return apiURL
}

// resolveCloudAPIURL: flag > env > saved (loopback saved only when the login
// recorded local_dev) > production default.
func resolveCloudAPIURL(flagValue string) (string, error) {
	if strings.TrimSpace(flagValue) != "" {
		return normalizeCloudAPIURL(flagValue)
	}
	if env := strings.TrimSpace(os.Getenv("CURLIX_API_URL")); env != "" {
		return normalizeCloudAPIURL(env)
	}
	saved := loadCloudSession()
	if saved.APIURL != "" {
		if normalized, err := normalizeCloudAPIURL(saved.APIURL); err == nil {
			if !isLoopbackHost(mustHostname(normalized)) || saved.LocalDev {
				return normalized, nil
			}
		}
	}
	return cloudDefaultAPIURL, nil
}

// resolveLoginAPIURL ignores any saved session: a stale dev login must not
// silently re-authenticate against localhost.
func resolveLoginAPIURL(flagValue string) (string, error) {
	if strings.TrimSpace(flagValue) != "" {
		return normalizeCloudAPIURL(flagValue)
	}
	if env := strings.TrimSpace(os.Getenv("CURLIX_API_URL")); env != "" {
		return normalizeCloudAPIURL(env)
	}
	return cloudDefaultAPIURL, nil
}

func mustHostname(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func resolveCloudToken() string {
	if env := strings.TrimSpace(os.Getenv("CURLIX_TOKEN")); env != "" {
		return env
	}
	return strings.TrimSpace(loadCloudSession().Token)
}

func resolveCloudOrg() string {
	if env := strings.TrimSpace(os.Getenv("CURLIX_ORGANIZATION_ID")); env != "" {
		return env
	}
	return strings.TrimSpace(loadCloudSession().OrganizationID)
}

// --- API client ---

type cloudClient struct {
	baseURL string
	token   string
	orgID   string
}

type cloudAPIError struct {
	Status int
	Detail string
}

func (e *cloudAPIError) Error() string {
	if e.Detail != "" {
		return e.Detail
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}

func (c *cloudClient) do(method, path string, payload any, auth bool) (map[string]any, error) {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, c.baseURL+"/api/v1"+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth && c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.orgID != "" {
		req.Header.Set("X-Curlix-Organization-Id", c.orgID)
	}
	resp, err := cloudHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s: %w", c.baseURL, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, cloudMaxResponseBytes))
	if err != nil {
		return nil, err
	}
	decoded := map[string]any{}
	_ = json.Unmarshal(data, &decoded)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &cloudAPIError{Status: resp.StatusCode, Detail: cloudErrorDetail(decoded)}
	}
	return decoded, nil
}

func cloudErrorDetail(body map[string]any) string {
	switch detail := body["detail"].(type) {
	case string:
		return detail
	case map[string]any:
		if msg, ok := detail["message"].(string); ok && msg != "" {
			return msg
		}
		if msg, ok := detail["detail"].(string); ok {
			return msg
		}
	case []any:
		if len(detail) > 0 {
			if first, ok := detail[0].(map[string]any); ok {
				if msg, ok := first["msg"].(string); ok {
					return msg
				}
			}
		}
	}
	return ""
}

func newCloudClient(apiFlag string) (*cloudClient, error) {
	base, err := resolveCloudAPIURL(apiFlag)
	if err != nil {
		return nil, err
	}
	token := resolveCloudToken()
	if token == "" {
		return nil, fmt.Errorf("not signed in — run `curlix login` first")
	}
	return &cloudClient{baseURL: base, token: token, orgID: resolveCloudOrg()}, nil
}

func cloudFail(err error) int {
	fmt.Fprintf(stderr, "curlix: %v\n", err)
	if apiErr, ok := err.(*cloudAPIError); ok && (apiErr.Status == 401 || apiErr.Status == 403) {
		fmt.Fprintln(stderr, "fix: run `curlix login` to sign in again")
	}
	return 1
}

// --- small flag parser: positional may come before flags (connect <name> --duration 2h) ---

type cloudFlags struct {
	Values     map[string]string
	Bools      map[string]bool
	Positional []string
}

func parseCloudFlags(args []string, valueFlags, boolFlags []string) (*cloudFlags, error) {
	out := &cloudFlags{Values: map[string]string{}, Bools: map[string]bool{}}
	isValue := map[string]bool{}
	for _, name := range valueFlags {
		isValue[name] = true
	}
	isBool := map[string]bool{}
	for _, name := range boolFlags {
		isBool[name] = true
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			out.Positional = append(out.Positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			out.Positional = append(out.Positional, arg)
			continue
		}
		name := strings.TrimLeft(arg, "-")
		value, hasValue := "", false
		if eq := strings.Index(name, "="); eq >= 0 {
			value, name, hasValue = name[eq+1:], name[:eq], true
		}
		switch {
		case isBool[name]:
			out.Bools[name] = true
		case isValue[name]:
			if !hasValue {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("flag --%s needs a value", name)
				}
				i++
				value = args[i]
			}
			out.Values[name] = value
		default:
			return nil, fmt.Errorf("unknown flag --%s", name)
		}
	}
	return out, nil
}

func parseCloudDuration(raw string) (int, error) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return 0, nil
	}
	unit := 1
	switch raw[len(raw)-1] {
	case 's':
		raw = raw[:len(raw)-1]
	case 'm':
		unit, raw = 60, raw[:len(raw)-1]
	case 'h':
		unit, raw = 3600, raw[:len(raw)-1]
	case 'd':
		unit, raw = 86400, raw[:len(raw)-1]
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid --duration %q — use forms like 30m, 2h, 1d", raw)
	}
	return n * unit, nil
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func cloudString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return v
	case float64:
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

func cloudMap(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	return nil
}

// --- login / logout / whoami ---

const cloudLoginUsage = `Usage: curlix login [--web] [--api-url <url>] [--no-browser]

Opens your browser to sign in to Curlix Cloud, then stores the session in
~/.curlix/config.json (owner-only). Next: curlix connect <name>
`

func runCloudLogin(args []string) int {
	flags, err := parseCloudFlags(args, []string{"api-url", "timeout"}, []string{"web", "no-browser", "help", "h"})
	if err != nil {
		fmt.Fprintf(stderr, "curlix login: %v\n%s", err, cloudLoginUsage)
		return 2
	}
	if flags.Bools["help"] || flags.Bools["h"] {
		fmt.Fprint(stdout, cloudLoginUsage)
		return 0
	}
	if len(flags.Positional) > 0 {
		fmt.Fprintf(stderr, "curlix login: unexpected argument %q\n%s", flags.Positional[0], cloudLoginUsage)
		return 2
	}
	base, err := resolveLoginAPIURL(flags.Values["api-url"])
	if err != nil {
		return cloudFail(err)
	}
	timeout := 180 * time.Second
	if raw := flags.Values["timeout"]; raw != "" {
		seconds, convErr := strconv.Atoi(raw)
		if convErr != nil || seconds <= 0 {
			fmt.Fprintf(stderr, "curlix login: invalid --timeout %q (seconds)\n", raw)
			return 2
		}
		timeout = time.Duration(seconds) * time.Second
	}
	code, redirectURI, err := browserLoginCode(base, !flags.Bools["no-browser"], timeout)
	if err != nil {
		return cloudFail(err)
	}
	client := &cloudClient{baseURL: base}
	minted, err := client.do(http.MethodPost, "/auth/cli/exchange",
		map[string]any{"code": code, "redirect_uri": redirectURI}, false)
	if err != nil {
		return cloudFail(err)
	}
	token := cloudString(minted, "access_token")
	if token == "" {
		return cloudFail(fmt.Errorf("browser login completed but no token was returned"))
	}
	client.token = token
	ident, err := client.do(http.MethodGet, "/auth/check", nil, true)
	if err != nil {
		return cloudFail(err)
	}
	orgID := cloudString(ident, "organization_id")
	if orgID == "" {
		orgID = cloudString(cloudMap(ident, "user"), "organization_id")
	}
	session := cloudSession{
		APIURL:         base,
		Token:          token,
		OrganizationID: orgID,
		TokenExpiresAt: cloudString(minted, "expires_at"),
		LocalDev:       isLoopbackHost(mustHostname(base)),
	}
	if err := saveCloudSession(session); err != nil {
		return cloudFail(err)
	}
	who := cloudString(ident, "email")
	if who == "" {
		who = cloudString(cloudMap(ident, "user"), "email")
	}
	if who != "" {
		fmt.Fprintf(stdout, "✓ signed in as %s (%s)\n", who, base)
	} else {
		fmt.Fprintf(stdout, "✓ signed in (%s)\n", base)
	}
	fmt.Fprintln(stdout, "Next: curlix connect <name>   (curlix access list shows your resources)")
	return 0
}

// browserLoginCode runs the RFC 8252 loopback flow and returns the one-time
// code + redirect URI. State is checked; the token never rides the redirect.
func browserLoginCode(apiBase string, openBrowser bool, timeout time.Duration) (string, string, error) {
	stateBytes := make([]byte, 24)
	if _, err := cloudRandRead(stateBytes); err != nil {
		return "", "", err
	}
	state := hex.EncodeToString(stateBytes)
	listener, err := cloudNetListen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", err
	}
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", listener.Addr().(*net.TCPAddr).Port)
	authorizeURL := cloudBrowserBase(apiBase) + "/api/v1/auth/cli/authorize?" +
		url.Values{"redirect_uri": {redirectURI}, "state": {state}}.Encode()

	type result struct {
		code string
		err  error
	}
	results := make(chan result, 1)
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			query := r.URL.Query()
			var res result
			switch {
			case query.Get("error") != "":
				res.err = fmt.Errorf("login failed: %s", query.Get("error"))
			case query.Get("code") == "":
				res.err = fmt.Errorf("login failed: no authorization code in callback")
			case query.Get("state") != state:
				res.err = fmt.Errorf("login aborted: state mismatch (possible CSRF)")
			default:
				res.code = query.Get("code")
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			if res.err == nil {
				fmt.Fprint(w, "<!doctype html><title>curlix</title><h2>✓ Signed in</h2><p>Close this window and continue in your terminal.</p>")
			} else {
				fmt.Fprint(w, "<!doctype html><title>curlix</title><h2>curlix login</h2><p>Login failed. Return to your terminal and try again.</p>")
			}
			select {
			case results <- res:
			default:
			}
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	fmt.Fprintf(stdout, "Open this link to sign in:\n  %s\n", authorizeURL)
	if openBrowser {
		_ = cloudOpenBrowser(authorizeURL)
	}
	select {
	case res := <-results:
		if res.err != nil {
			return "", "", res.err
		}
		return res.code, redirectURI, nil
	case <-time.After(timeout):
		return "", "", fmt.Errorf("timed out waiting for browser login — open the link above, sign in, and click Allow")
	}
}

func runCloudLogout(args []string) int {
	if len(args) > 0 && args[0] != "--help" && args[0] != "-h" {
		fmt.Fprintf(stderr, "curlix logout: unexpected argument %q\n", args[0])
		return 2
	}
	if err := os.Remove(cloudConfigPath()); err != nil && !os.IsNotExist(err) {
		return cloudFail(err)
	}
	fmt.Fprintln(stdout, "✓ signed out (saved session removed)")
	return 0
}

func runCloudWhoami(args []string) int {
	flags, err := parseCloudFlags(args, []string{"api-url"}, []string{"help", "h"})
	if err != nil {
		fmt.Fprintf(stderr, "curlix whoami: %v\n", err)
		return 2
	}
	client, err := newCloudClient(flags.Values["api-url"])
	if err != nil {
		return cloudFail(err)
	}
	ident, err := client.do(http.MethodGet, "/auth/check", nil, true)
	if err != nil {
		return cloudFail(err)
	}
	who := cloudString(ident, "email")
	if who == "" {
		who = cloudString(cloudMap(ident, "user"), "email")
	}
	orgID := cloudString(ident, "organization_id")
	if orgID == "" {
		orgID = cloudString(cloudMap(ident, "user"), "organization_id")
	}
	fmt.Fprintf(stdout, "%s\napi: %s\norganization: %s\n", who, client.baseURL, orgID)
	return 0
}

// --- connect / access ---

const cloudConnectUsage = `Usage: curlix connect <name> [--duration 2h] [--open] [--reason <text>]
       curlix access list
       curlix access mint|request <name> [same flags as connect]

Connects by resource name (id also works). JIT-gated resources open an
access request and wait for approval. --open prints a ready-to-run native
client command.

Examples (popular 8):
  curlix connect my-postgres --duration 2h --open   # psql
  curlix connect prod-mysql --open                  # mysql
  curlix connect orders-mongo --open                # mongosh
  curlix connect prod-cluster --open                # writes kubeconfig, kubectl
  curlix connect my-mcp-tools                       # MCP OAuth endpoint
  curlix connect my-sqlserver                       # Sidecar listener (cloud: Setup needed)
  curlix connect my-ssh-host                        # Sidecar listener (cloud: Setup needed)
  curlix connect my-http-api                        # Sidecar listener (cloud: Setup needed)
`

type cloudRole struct {
	ID             string
	Name           string
	Driver         string
	Decision       string
	Gate           string
	CredentialMode string
	ConnectionRef  map[string]any
}

func fetchCloudRoles(client *cloudClient) ([]cloudRole, error) {
	data, err := client.do(http.MethodGet, "/data/access/resource-roles", nil, true)
	if err != nil {
		return nil, err
	}
	var rawList []any
	for _, key := range []string{"resource_roles", "roles", "data", "items"} {
		if list, ok := data[key].([]any); ok {
			rawList = list
			break
		}
	}
	roles := make([]cloudRole, 0, len(rawList))
	for _, item := range rawList {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		decision := cloudString(m, "decision")
		if decision == "" {
			decision = cloudString(cloudMap(m, "decision"), "decision")
		}
		conn := cloudMap(m, "connection_ref")
		driver := cloudString(conn, "driver")
		if driver == "" {
			driver = cloudString(m, "driver")
		}
		roles = append(roles, cloudRole{
			ID:             cloudString(m, "id"),
			Name:           cloudString(m, "name"),
			Driver:         driver,
			Decision:       strings.ToLower(decision),
			Gate:           strings.ToLower(cloudString(m, "gate")),
			CredentialMode: strings.ToLower(cloudString(m, "credential_mode")),
			ConnectionRef:  conn,
		})
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i].Name < roles[j].Name })
	return roles, nil
}

// resolveCloudRole matches id, then exact name, then a unique
// case-insensitive name. Ambiguity and unknown names fail closed.
func resolveCloudRole(roles []cloudRole, target string) (cloudRole, error) {
	target = strings.TrimSpace(target)
	for _, role := range roles {
		if role.ID == target {
			return role, nil
		}
	}
	var exact, folded []cloudRole
	for _, role := range roles {
		if role.Name == target {
			exact = append(exact, role)
		} else if strings.EqualFold(role.Name, target) {
			folded = append(folded, role)
		}
	}
	matches := exact
	if len(matches) == 0 {
		matches = folded
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		names := make([]string, 0, len(matches))
		for _, role := range matches {
			names = append(names, fmt.Sprintf("%s (%s)", role.Name, role.ID))
		}
		return cloudRole{}, fmt.Errorf("%q matches more than one resource: %s — connect by id", target, strings.Join(names, ", "))
	}
	available := make([]string, 0, len(roles))
	for _, role := range roles {
		available = append(available, role.Name)
	}
	if len(available) == 0 {
		return cloudRole{}, fmt.Errorf("no resources available for your account")
	}
	return cloudRole{}, fmt.Errorf("no resource named %q — yours: %s", target, strings.Join(available, ", "))
}

func runCloudAccess(args []string) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
		fmt.Fprint(stdout, cloudConnectUsage)
		return 0
	}
	switch args[0] {
	case "list":
		return runCloudAccessList(args[1:])
	case "mint", "request":
		return runCloudConnect(args[1:])
	default:
		fmt.Fprintf(stderr, "curlix access: unknown subcommand %q\n%s", args[0], cloudConnectUsage)
		return 2
	}
}

func runCloudAccessList(args []string) int {
	flags, err := parseCloudFlags(args, []string{"api-url"}, []string{"help", "h"})
	if err != nil {
		fmt.Fprintf(stderr, "curlix access list: %v\n", err)
		return 2
	}
	client, err := newCloudClient(flags.Values["api-url"])
	if err != nil {
		return cloudFail(err)
	}
	roles, err := fetchCloudRoles(client)
	if err != nil {
		return cloudFail(err)
	}
	if len(roles) == 0 {
		fmt.Fprintln(stdout, "No resources available.")
		return 0
	}
	nameWidth, driverWidth := len("NAME"), len("DRIVER")
	for _, role := range roles {
		if len(role.Name) > nameWidth {
			nameWidth = len(role.Name)
		}
		if len(role.Driver) > driverWidth {
			driverWidth = len(role.Driver)
		}
	}
	fmt.Fprintf(stdout, "%-*s  %-*s  %s\n", nameWidth, "NAME", driverWidth, "DRIVER", "ACCESS")
	for _, role := range roles {
		access := role.Decision
		if access == "" {
			access = "-"
		}
		fmt.Fprintf(stdout, "%-*s  %-*s  %s\n", nameWidth, role.Name, driverWidth, role.Driver, access)
	}
	fmt.Fprintln(stdout, "\nConnect: curlix connect <name>")
	return 0
}

var cloudEphemeralModes = map[string]bool{"rds_iam": true, "vault_dynamic": true, "session_user": true}
var cloudDefaultListenerPort = map[string]int{
	"postgres": 15433, "mysql": 13306, "mongo": 27019,
	"sqlserver": 11433, "kubernetes": 16443,
}

// normalizeCloudDriver folds aliases to the popular-8 canonical driver.
func normalizeCloudDriver(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "postgresql", "pgsql":
		return "postgres"
	case "mariadb":
		return "mysql"
	case "mongodb":
		return "mongo"
	case "mssql", "sql-server", "sql_server":
		return "sqlserver"
	case "k8s":
		return "kubernetes"
	case "https", "http-api", "http-apis", "rest":
		return "http"
	case "aws-cli", "aws_cli":
		return "aws"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func runCloudConnect(args []string) int {
	flags, err := parseCloudFlags(args,
		[]string{"api-url", "duration", "ttl", "reason", "database", "host", "port", "wait-timeout", "poll-interval", "output"},
		[]string{"open", "no-wait", "help", "h"})
	if err != nil {
		fmt.Fprintf(stderr, "curlix connect: %v\n%s", err, cloudConnectUsage)
		return 2
	}
	if flags.Bools["help"] || flags.Bools["h"] {
		fmt.Fprint(stdout, cloudConnectUsage)
		return 0
	}
	if len(flags.Positional) != 1 {
		fmt.Fprintf(stderr, "curlix connect: give one resource name\n%s", cloudConnectUsage)
		return 2
	}
	durationSeconds, err := parseCloudDuration(flags.Values["duration"])
	if err != nil {
		fmt.Fprintf(stderr, "curlix connect: %v\n", err)
		return 2
	}
	ttlSeconds := 0
	if raw := flags.Values["ttl"]; raw != "" {
		ttlSeconds, err = strconv.Atoi(raw)
		if err != nil || ttlSeconds < 0 {
			fmt.Fprintf(stderr, "curlix connect: invalid --ttl %q (seconds)\n", raw)
			return 2
		}
	}
	waitTimeout, pollInterval := 600, 5
	if raw := flags.Values["wait-timeout"]; raw != "" {
		if waitTimeout, err = strconv.Atoi(raw); err != nil || waitTimeout <= 0 {
			fmt.Fprintf(stderr, "curlix connect: invalid --wait-timeout %q (seconds)\n", raw)
			return 2
		}
	}
	if raw := flags.Values["poll-interval"]; raw != "" {
		if pollInterval, err = strconv.Atoi(raw); err != nil || pollInterval <= 0 {
			fmt.Fprintf(stderr, "curlix connect: invalid --poll-interval %q (seconds)\n", raw)
			return 2
		}
	}
	client, err := newCloudClient(flags.Values["api-url"])
	if err != nil {
		return cloudFail(err)
	}
	roles, err := fetchCloudRoles(client)
	if err != nil {
		return cloudFail(err)
	}
	role, err := resolveCloudRole(roles, flags.Positional[0])
	if err != nil {
		return cloudFail(err)
	}
	if role.Gate == "jit_access" && role.Decision != "allow" {
		done, code := ensureCloudJITAccess(client, role, durationSeconds, flags.Values["reason"],
			!flags.Bools["no-wait"], waitTimeout, pollInterval)
		if !done {
			return code
		}
	}
	switch normalizeCloudDriver(role.Driver) {
	case "kubernetes":
		return connectKubernetes(client, role, ttlSeconds, flags)
	case "mcp":
		return connectMCP(client, role)
	case "sqlserver", "ssh", "http":
		return connectSidecarOnly(role)
	case "aws":
		return connectAWS(role)
	}
	if role.CredentialMode != "" && !cloudEphemeralModes[role.CredentialMode] {
		return connectViaProxySession(client, role, ttlSeconds, flags)
	}
	return connectViaCredentials(client, role, ttlSeconds, flags.Bools["open"])
}

func ensureCloudJITAccess(client *cloudClient, role cloudRole, durationSeconds int, reason string,
	wait bool, waitTimeout, pollInterval int) (bool, int) {
	payload := map[string]any{"resource_role_id": role.ID, "mode": "jit_access"}
	if reason != "" {
		payload["justification"] = reason
	}
	if durationSeconds > 0 {
		payload["requested_ttl_seconds"] = durationSeconds
	}
	out, err := client.do(http.MethodPost, "/data/access/requests", payload, true)
	if err != nil {
		return false, cloudFail(err)
	}
	requestID := cloudString(out, "id")
	status := strings.ToLower(cloudString(out, "status"))
	fmt.Fprintf(stdout, "✓ access request opened for %s (id=%s)\n", role.Name, requestID)
	if durationSeconds > 0 {
		fmt.Fprintf(stdout, "  requested window: %ds (an approver may adjust it)\n", durationSeconds)
	}
	if status == "approved" {
		return true, 0
	}
	if !wait {
		fmt.Fprintf(stdout, "  re-run `curlix connect %s` once it is approved.\n", shellQuote(role.Name))
		return false, 0
	}
	fmt.Fprintln(stdout, "  waiting for an approver to decide… (Ctrl-C to stop)")
	deadline := cloudNow().Add(time.Duration(waitTimeout) * time.Second)
	for cloudNow().Before(deadline) {
		cloudSleep(time.Duration(pollInterval) * time.Second)
		detail, err := client.do(http.MethodGet, "/data/access/requests/"+url.PathEscape(requestID), nil, true)
		if err != nil {
			continue // transient poll errors keep waiting, deadline still applies
		}
		switch strings.ToLower(cloudString(detail, "status")) {
		case "approved":
			fmt.Fprintln(stdout, "✓ access approved")
			return true, 0
		case "denied", "expired", "cancelled":
			return false, cloudFail(fmt.Errorf("access request %s", strings.ToLower(cloudString(detail, "status"))))
		}
	}
	return false, cloudFail(fmt.Errorf("timed out after %ds waiting for approval; the request is still pending", waitTimeout))
}

func connectViaCredentials(client *cloudClient, role cloudRole, ttlSeconds int, doOpen bool) int {
	payload := map[string]any{}
	if ttlSeconds > 0 {
		payload["ttl_seconds"] = ttlSeconds
	}
	cred, err := client.do(http.MethodPost,
		"/data/studio/connections/"+url.PathEscape(role.ID)+"/credentials", payload, true)
	if err != nil {
		return cloudFail(err)
	}
	name := cloudString(cred, "resource_role_name")
	if name == "" {
		name = role.Name
	}
	driver := normalizeCloudDriver(cloudString(cred, "driver"))
	fmt.Fprintf(stdout, "✓ credentials for %s\n", name)
	fmt.Fprintf(stdout, "  user=%s host=%s port=%s db=%s\n",
		cloudString(cred, "username"), cloudString(cred, "host"),
		cloudString(cred, "port"), cloudString(cred, "database"))
	if expires := cloudString(cred, "expires_at"); expires != "" {
		fmt.Fprintf(stdout, "  expires_at=%s\n", expires)
	}
	stringsMap := cloudMap(cred, "connection_strings")
	for _, label := range []string{"uri", "psql", "mysql", "jdbc"} {
		if value := cloudString(stringsMap, label); value != "" {
			fmt.Fprintf(stdout, "  %s: %s\n", label, value)
		}
	}
	secret := cloudString(cred, "password")
	if secret != "" {
		fmt.Fprintf(stdout, "  password: %s\n", secret)
	}
	if !doOpen {
		return 0
	}
	host, port := cloudString(cred, "host"), cloudString(cred, "port")
	db, user := cloudString(cred, "database"), cloudString(cred, "username")
	switch driver {
	case "postgres":
		dsn := fmt.Sprintf("host=%s port=%s dbname=%s user=%s", host, port, db, user)
		if ssl := cloudString(cred, "ssl_mode"); ssl != "" {
			dsn += " sslmode=" + ssl
		}
		fmt.Fprintf(stdout, "  Run this to connect:\n  PGPASSWORD=%s psql %s\n", shellQuote(secret), shellQuote(dsn))
		return 0
	case "mysql":
		fmt.Fprintf(stdout, "  Run this to connect:\n  MYSQL_PWD=%s mysql --host=%s --port=%s --user=%s --database=%s\n",
			shellQuote(secret), shellQuote(host), shellQuote(port), shellQuote(user), shellQuote(db))
		return 0
	case "mongo":
		fmt.Fprintf(stdout, "  Run this to connect:\n  mongosh %s\n",
			shellQuote(fmt.Sprintf("mongodb://%s:%s@%s:%s/%s", url.QueryEscape(user), url.QueryEscape(secret), host, port, db)))
		return 0
	case "sqlserver":
		fmt.Fprintf(stdout, "  Run this to connect:\n  SQLCMDPASSWORD=%s sqlcmd -S %s,%s -U %s -d %s -C\n",
			shellQuote(secret), shellQuote(host), shellQuote(port), shellQuote(user), shellQuote(db))
		return 0
	default:
		return cloudFail(fmt.Errorf("cannot auto-open driver %q — use the connection string above", driver))
	}
}

func connectViaProxySession(client *cloudClient, role cloudRole, ttlSeconds int, flags *cloudFlags) int {
	db := flags.Values["database"]
	if db == "" {
		db = cloudString(role.ConnectionRef, "database_name")
	}
	if db == "" {
		db = cloudString(role.ConnectionRef, "database")
	}
	payload := map[string]any{}
	if ttlSeconds > 0 {
		payload["ttl_seconds"] = ttlSeconds
	}
	if db != "" {
		payload["requested_database"] = db
	}
	sess, err := client.do(http.MethodPost,
		"/data/studio/connections/"+url.PathEscape(role.ID)+"/proxy-session", payload, true)
	if err != nil {
		return cloudFail(err)
	}
	token := cloudString(sess, "session_token")
	user := cloudString(sess, "username_hint")
	if user == "" {
		user = "curlix"
	}
	driver := normalizeCloudDriver(cloudString(sess, "driver"))
	if driver == "" {
		driver = normalizeCloudDriver(role.Driver)
	}
	host := flags.Values["host"]
	if host == "" {
		host = cloudString(sess, "tunnel_hostname")
	}
	if host == "" {
		host = cloudString(sess, "listener_host")
	}
	if host == "" {
		host = strings.TrimSpace(os.Getenv("CURLIX_AGENT_HOST"))
	}
	if host == "" {
		host = "localhost"
	}
	port := 0
	if raw := flags.Values["port"]; raw != "" {
		port, _ = strconv.Atoi(raw)
	}
	if port == 0 {
		port, _ = strconv.Atoi(cloudString(sess, "listener_port"))
	}
	if port == 0 {
		port = cloudDefaultListenerPort[driver]
	}
	if port == 0 {
		port = 15432
	}
	name := cloudString(sess, "resource_role_name")
	if name == "" {
		name = role.Name
	}
	fmt.Fprintf(stdout, "✓ proxy session for %s\n", name)
	fmt.Fprintf(stdout, "  listener=%s:%d driver=%s db=%s\n", host, port, driver, db)
	if expires := cloudString(sess, "expires_at"); expires != "" {
		fmt.Fprintf(stdout, "  expires_at=%s\n", expires)
	}
	fmt.Fprintln(stdout, "  Point your native client at the listener; paste the token below as the PASSWORD.")
	fmt.Fprintf(stdout, "  user: %s\n  password (session token): %s\n", user, token)
	if uri := proxyConnectionString(driver, host, port, db, user, token); uri != "" {
		fmt.Fprintf(stdout, "  %s\n", uri)
	}
	if !flags.Bools["open"] {
		return 0
	}
	switch driver {
	case "postgres":
		dsn := fmt.Sprintf("host=%s port=%d dbname=%s user=%s sslmode=require", host, port, db, user)
		fmt.Fprintf(stdout, "  Run this to connect:\n  PGPASSWORD=%s psql %s\n", shellQuote(token), shellQuote(dsn))
		return 0
	case "mysql":
		fmt.Fprintf(stdout, "  Run this to connect:\n  MYSQL_PWD=%s mysql --host=%s --port=%d --user=%s --database=%s\n",
			shellQuote(token), shellQuote(host), port, shellQuote(user), shellQuote(db))
		return 0
	case "mongo":
		fmt.Fprintf(stdout, "  Run this to connect:\n  mongosh %s\n", shellQuote(proxyConnectionString(driver, host, port, db, user, token)))
		return 0
	case "sqlserver":
		fmt.Fprintf(stdout, "  Run this to connect:\n  SQLCMDPASSWORD=%s sqlcmd -S %s,%d -U %s -d %s -C\n",
			shellQuote(token), shellQuote(host), port, shellQuote(user), shellQuote(db))
		return 0
	default:
		return cloudFail(fmt.Errorf("cannot auto-open driver %q — use the connection string above", driver))
	}
}

func proxyConnectionString(driver, host string, port int, db, user, token string) string {
	escapedUser := url.QueryEscape(user)
	escapedToken := url.QueryEscape(token)
	switch driver {
	case "postgres":
		return fmt.Sprintf("postgresql://%s:%s@%s:%d/%s?sslmode=require", escapedUser, escapedToken, host, port, db)
	case "mysql":
		return fmt.Sprintf("mysql://%s:%s@%s:%d/%s", escapedUser, escapedToken, host, port, db)
	case "mongo":
		return fmt.Sprintf("mongodb://%s:%s@%s:%d/%s", escapedUser, escapedToken, host, port, db)
	case "sqlserver":
		return fmt.Sprintf("sqlserver://%s:%s@%s:%d/%s", escapedUser, escapedToken, host, port, db)
	}
	return ""
}

// --- Kubernetes: mint k8s proxy-session, write kubeconfig (0600) ---

func kubeconfigSlug(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "cluster"
	}
	return b.String()
}

func connectKubernetes(client *cloudClient, role cloudRole, ttlSeconds int, flags *cloudFlags) int {
	payload := map[string]any{}
	if ttlSeconds > 0 {
		payload["ttl_seconds"] = ttlSeconds
	}
	sess, err := client.do(http.MethodPost,
		"/data/studio/connections/"+url.PathEscape(role.ID)+"/k8s-proxy-session", payload, true)
	if err != nil {
		return cloudFail(err)
	}
	token := cloudString(sess, "session_token")
	if token == "" {
		return cloudFail(fmt.Errorf("kubernetes session mint returned no token"))
	}
	clusterRef := cloudString(sess, "cluster_ref")
	if clusterRef == "" {
		clusterRef = cloudString(role.ConnectionRef, "cluster_ref")
	}
	if clusterRef == "" {
		clusterRef = role.Name
	}
	host := flags.Values["host"]
	if host == "" {
		host = cloudString(sess, "listener_host")
	}
	if host == "" {
		host = "localhost"
	}
	port := 0
	if raw := flags.Values["port"]; raw != "" {
		port, _ = strconv.Atoi(raw)
	}
	if port == 0 {
		port, _ = strconv.Atoi(cloudString(sess, "listener_port"))
	}
	if port == 0 {
		port = cloudDefaultListenerPort["kubernetes"]
	}
	path := flags.Values["output"]
	if path == "" {
		path = filepath.Join(cloudConfigDir(), "kubeconfigs", kubeconfigSlug(clusterRef)+".yaml")
	}
	caPEM := cloudString(sess, "listener_ca_pem")
	clusterTLS := "    insecure-skip-tls-verify: true\n"
	if caPEM != "" {
		clusterTLS = "    certificate-authority-data: " +
			base64.StdEncoding.EncodeToString([]byte(caPEM)) + "\n"
	}
	kubeconfig := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: %s
  cluster:
    server: https://%s:%d
%susers:
- name: %s
  user:
    token: %s
contexts:
- name: %s
  context:
    cluster: %s
    user: %s
current-context: %s
`, clusterRef, host, port, clusterTLS, clusterRef, token, clusterRef, clusterRef, clusterRef, clusterRef)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return cloudFail(err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(kubeconfig), 0o600); err != nil {
		return cloudFail(err)
	}
	if err := cloudChmod(tmp, 0o600); err != nil {
		return cloudFail(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return cloudFail(err)
	}
	fmt.Fprintf(stdout, "✓ kubeconfig for %s\n", clusterRef)
	fmt.Fprintf(stdout, "  server = https://%s:%d\n", host, port)
	if caPEM != "" {
		fmt.Fprintln(stdout, "  TLS: verified against this org's registered agent cert (real pinning)")
	} else {
		fmt.Fprintln(stdout, "  TLS: verification disabled (no cert registered — ask an admin, Administration → Connectivity)")
	}
	if expires := cloudString(sess, "expires_at"); expires != "" {
		fmt.Fprintf(stdout, "  session expires_at=%s\n", expires)
	}
	fmt.Fprintf(stdout, "  wrote %s\n", path)
	fmt.Fprintf(stdout, "  kubectl --kubeconfig %s get pods\n", shellQuote(path))
	return 0
}

// --- MCP tools: OAuth endpoint on this deployment, no token to paste ---

func connectMCP(client *cloudClient, role cloudRole) int {
	endpoint := client.baseURL + "/api/v1/mcp"
	fmt.Fprintf(stdout, "✓ MCP endpoint for %s\n", role.Name)
	fmt.Fprintf(stdout, "  %s\n", endpoint)
	fmt.Fprintln(stdout, "  Sign-in is OAuth in your MCP client — no API key to paste.")
	fmt.Fprintf(stdout, "  Claude Code:\n  claude mcp add --transport http curlix %s\n", shellQuote(endpoint))
	fmt.Fprintf(stdout, "  Cursor (~/.cursor/mcp.json):\n  {\"mcpServers\":{\"curlix\":{\"url\":%s}}}\n",
		strconv.Quote(endpoint))
	return 0
}

// --- SQL Server / SSH / HTTP: no cloud dispatch yet, Sidecar listener path ---

func connectSidecarOnly(role cloudRole) int {
	driver := normalizeCloudDriver(role.Driver)
	protocol, listen, clientCmd := driver, "", ""
	switch driver {
	case "sqlserver":
		protocol, listen = "mssql", "127.0.0.1:11433"
		clientCmd = "sqlcmd -S 127.0.0.1,11433 -U <user> -d <db> -C"
	case "ssh":
		listen = "127.0.0.1:12222"
		clientCmd = "ssh -p 12222 <caller>@127.0.0.1"
	case "http":
		listen = "127.0.0.1:18080"
		clientCmd = "curl http://127.0.0.1:18080/"
	}
	fmt.Fprintf(stderr, "curlix: %s is Setup needed in Curlix Cloud — no cloud dispatch serves it yet, so no session was minted.\n", role.Name)
	fmt.Fprintln(stderr, "Run it through a Sidecar OR Agent listener in your VPC (curlix.yaml):")
	fmt.Fprintf(stderr, "  listeners:\n    - {name: %s, protocol: %s, listen: %s, upstream: <upstream>}\n",
		kubeconfigSlug(role.Name), protocol, listen)
	fmt.Fprintf(stderr, "  curlix sidecar --config curlix.yaml   # or: curlix agent\n")
	fmt.Fprintf(stderr, "  %s\n", clientCmd)
	return 1
}

// --- AWS: no credential vending endpoint yet ---

func connectAWS(role cloudRole) int {
	account := cloudString(role.ConnectionRef, "aws_account_id")
	if account == "" {
		account = cloudString(role.ConnectionRef, "account")
	}
	region := cloudString(role.ConnectionRef, "region")
	fmt.Fprintf(stderr, "curlix: %s is Setup needed — Curlix does not vend AWS CLI credentials yet, so nothing was minted.\n", role.Name)
	if account != "" || region != "" {
		fmt.Fprintf(stderr, "  account=%s region=%s\n", account, region)
	}
	fmt.Fprintln(stderr, "  AWS databases work today: curlix connect <postgres-or-mysql-name> --open (RDS IAM mints short-lived credentials).")
	fmt.Fprintln(stderr, "  For the AWS CLI itself, use your existing SSO profile: aws sso login --profile <profile>")
	return 1
}
