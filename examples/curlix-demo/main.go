// Command curlix-demo is the local one-command Curlix demo harness.
//
// Scope, stated plainly so the output is never over-read:
//
//   - Database section: real product code. It calls
//     internal/agent/dbquery.Execute with a strict MaskingPlan — the same
//     in-process enforcement the Agent applies on governed dispatch —
//     against a seeded local Postgres. The demo supplies the plan directly
//     instead of receiving it from the Curlix control plane.
//   - HTTP section: assertions against the product Agent HTTP listener
//     (mask / block / hold) in front of the seeded demo API.
//
// Subcommands:
//
//	serve-api  seeded upstream demo API (raw dummy data)
//	assert     run every assertion; exit non-zero on the first failure
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/curlix-io/curlix/internal/agent/dbquery"
	"github.com/curlix-io/curlix/internal/mask"
)

// customer is one seeded dummy record, shared by seed.sql and the demo API.
// Proper dummy names, example.com addresses, 555-01xx phones, and
// never-issued-style SSNs only — no real person's data anywhere in the demo.
type customer struct {
	ID       int    `json:"id"`
	FullName string `json:"full_name"`
	Email    string `json:"email"`
	SSN      string `json:"ssn"`
	Phone    string `json:"phone"`
	City     string `json:"city"`
}

var seedCustomers = []customer{
	{ID: 1, FullName: "Maya Patel", Email: "maya.patel@example.com", SSN: "123-45-6789", Phone: "555-0142", City: "Austin"},
	{ID: 2, FullName: "Jordan Lee", Email: "jordan.lee@example.com", SSN: "234-56-7890", Phone: "555-0177", City: "Denver"},
	{ID: 3, FullName: "Priya Nair", Email: "priya.nair@example.com", SSN: "345-67-8901", Phone: "555-0119", City: "Seattle"},
}

// Seams for tests.
var (
	stdout         io.Writer = os.Stdout
	stderr         io.Writer = os.Stderr
	exitProcess              = os.Exit
	osArgs                   = os.Args
	executeQuery             = dbquery.Execute
	listenAndServe           = http.ListenAndServe
	sleep                    = time.Sleep
)

func main() { exitProcess(run(osArgs[1:])) }

func run(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(stderr, "usage: curlix-demo {serve-api|assert}")
		return 2
	}
	var err error
	switch args[0] {
	case "serve-api":
		err = serveAPI(envOr("DEMO_API_LISTEN", ":8080"))
	case "assert":
		err = runAssertions()
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", args[0])
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "curlix-demo FAIL:", err)
		return 1
	}
	return 0
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// ---------- seeded upstream API (raw dummy data, demo only) ----------

type apiState struct {
	mu      sync.Mutex
	exports int
	deletes int
}

func serveAPI(listen string) error {
	state := &apiState{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /customers", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"customers": seedCustomers})
	})
	mux.HandleFunc("DELETE /customers/{id}", func(w http.ResponseWriter, _ *http.Request) {
		state.mu.Lock()
		state.deletes++
		state.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
	})
	mux.HandleFunc("POST /customers/{id}/export", func(w http.ResponseWriter, _ *http.Request) {
		state.mu.Lock()
		state.exports++
		state.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"exported": true})
	})
	// Demo bookkeeping so assertions can prove blocked/held calls never
	// reached the upstream API.
	mux.HandleFunc("GET /__stats", func(w http.ResponseWriter, _ *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"exports": state.exports, "deletes": state.deletes})
	})
	fmt.Fprintln(stdout, "curlix-demo api (seeded, raw dummy data) listening on", listen)
	return listenAndServe(listen, mux)
}

func writeJSON(w http.ResponseWriter, status int, payload map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// ---------- assertions ----------

type checker struct{ step int }

func (c *checker) pass(name string) {
	c.step++
	fmt.Fprintf(stdout, "PASS %d. %s\n", c.step, name)
}

func (c *checker) require(cond bool, format string, args ...any) error {
	if !cond {
		return fmt.Errorf(format, args...)
	}
	return nil
}

func runAssertions() error {
	c := &checker{}
	fmt.Fprintln(stdout, "Curlix one-command demo — asserted output")
	fmt.Fprintln(stdout, "DB: real dbquery.Execute + strict MaskingPlan (plan supplied by demo, not control plane)")
	fmt.Fprintln(stdout, "HTTP: product agent.httpListeners (curlix agent) mask/block/hold")
	fmt.Fprintln(stdout)

	if err := assertDatabase(c); err != nil {
		return err
	}
	if err := assertHTTP(c); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\ncurlix-demo OK — %d assertions passed\n", c.step)
	return nil
}

func demoTarget() dbquery.Target {
	return dbquery.Target{
		DBType:       "postgres",
		DatabaseName: envOr("DEMO_DB_NAME", "appdb"),
		Host:         envOr("DEMO_DB_HOST", "db:5432"),
		User:         envOr("DEMO_DB_USER", "demo"),
		Password:     envOr("DEMO_DB_PASSWORD", "demo"),
		SSLMode:      "disable",
	}
}

func demoOptions(plan *dbquery.MaskingPlan) dbquery.Options {
	return dbquery.Options{
		// Live in-process masking chain: strict plans fail closed without one.
		Masker:          mask.NewChain(mask.NewLocal(mask.LocalConfig{})),
		ApplyPII:        true,
		MaskingPlan:     plan,
		EnforceReadOnly: true,
		Timeout:         15 * time.Second,
	}
}

func rowsOf(result map[string]any) []map[string]any {
	results, _ := result["results"].(map[string]any)
	rows, _ := results["data"].([]map[string]any)
	return rows
}

func rawAbsent(c *checker, label string, result map[string]any, secrets ...string) error {
	encoded, err := json.Marshal(result)
	if err != nil {
		return err
	}
	for _, secret := range secrets {
		if err := c.require(!strings.Contains(string(encoded), secret),
			"%s: raw value %q leaked in result %s", label, secret, encoded); err != nil {
			return err
		}
	}
	return nil
}

func assertDatabase(c *checker) error {
	ctx := context.Background()
	target := demoTarget()

	// Wait for the seeded database (compose healthcheck normally covers
	// this; retry here so `assert` also works against a just-started stack).
	var lastErr error
	for attempt := 0; attempt < 30; attempt++ {
		_, lastErr = executeQuery(ctx, target, "postgres", target.DatabaseName,
			"SELECT 1 AS ok", demoOptions(nil))
		if lastErr == nil {
			break
		}
		sleep(time.Second)
	}
	if lastErr != nil {
		return fmt.Errorf("database never became ready: %w", lastErr)
	}

	// 1. Alias masking: email/ssn renamed in the SELECT list are still
	// masked whole-cell because the plan keys on the output name.
	aliasPlan := &dbquery.MaskingPlan{
		Version: 1,
		Strict:  true,
		Outputs: []dbquery.MaskingOutput{
			{Name: "contact", Source: "email"},
			{Name: "tax_id", Source: "ssn"},
		},
	}
	result, err := executeQuery(ctx, target, "postgres", target.DatabaseName,
		"SELECT full_name, email AS contact, ssn AS tax_id FROM customers ORDER BY id",
		demoOptions(aliasPlan))
	if err != nil {
		return fmt.Errorf("alias query: %w", err)
	}
	rows := rowsOf(result)
	if err := c.require(len(rows) == len(seedCustomers), "alias query: want %d rows, got %d (%v)", len(seedCustomers), len(rows), result); err != nil {
		return err
	}
	for i, row := range rows {
		if err := c.require(row["contact"] == "[MASKED]" && row["tax_id"] == "[MASKED]",
			"alias query row %d not masked: %v", i, row); err != nil {
			return err
		}
		if err := c.require(row["full_name"] == seedCustomers[i].FullName,
			"alias query row %d: unclassified full_name changed: %v", i, row); err != nil {
			return err
		}
	}
	if err := rawAbsent(c, "alias query", result,
		seedCustomers[0].Email, seedCustomers[0].SSN, seedCustomers[1].Email, seedCustomers[2].SSN); err != nil {
		return err
	}
	c.pass("DB alias masking: email AS contact / ssn AS tax_id -> [MASKED], full_name visible, raw absent")

	// 2. Transform masking: upper/substring/base64 of a classified column
	// is still classified and masked whole-cell.
	transformPlan := &dbquery.MaskingPlan{
		Version: 1,
		Strict:  true,
		Outputs: []dbquery.MaskingOutput{
			{Name: "contact_upper", Source: "email", Transform: "upper"},
			{Name: "tax_tail", Source: "ssn", Transform: "substr"},
			{Name: "contact_b64", Source: "email", Transform: "base64"},
		},
	}
	result, err = executeQuery(ctx, target, "postgres", target.DatabaseName,
		"SELECT full_name, upper(email) AS contact_upper, substring(ssn FROM 8) AS tax_tail, "+
			"encode(email::bytea, 'base64') AS contact_b64 FROM customers ORDER BY id",
		demoOptions(transformPlan))
	if err != nil {
		return fmt.Errorf("transform query: %w", err)
	}
	rows = rowsOf(result)
	if err := c.require(len(rows) == len(seedCustomers), "transform query: want %d rows, got %d", len(seedCustomers), len(rows)); err != nil {
		return err
	}
	for i, row := range rows {
		for _, col := range []string{"contact_upper", "tax_tail", "contact_b64"} {
			if err := c.require(row[col] == "[MASKED]",
				"transform query row %d column %s not masked whole-cell: %v", i, col, row); err != nil {
				return err
			}
		}
	}
	if err := rawAbsent(c, "transform query", result,
		strings.ToUpper(seedCustomers[0].Email), "6789", "bWF5YS5wYXRlbEBleGFtcGxlLmNvbQ=="); err != nil {
		return err
	}
	stats, _ := result["masking_stats"].(map[string]any)
	if err := c.require(stats["plan_applied"] == true && stats["outputs_masked"] == 3,
		"transform query: masking_stats wrong: %v", stats); err != nil {
		return err
	}
	c.pass("DB transform masking: upper(email) / substring(ssn) / base64(email) -> [MASKED] whole-cell")

	// 3. SELECT * fail-closed: strict plan, unknown lineage over classified
	// sources -> error before execution, no rows produced.
	starPlan := &dbquery.MaskingPlan{
		Version:           1,
		Strict:            true,
		UnknownLineage:    true,
		ClassifiedSources: []string{"email", "ssn"},
	}
	result, err = executeQuery(ctx, target, "postgres", target.DatabaseName,
		"SELECT * FROM customers ORDER BY id", demoOptions(starPlan))
	if err := c.require(err != nil, "SELECT * must fail closed, got result %v", result); err != nil {
		return err
	}
	if err := c.require(strings.Contains(err.Error(), "unknown lineage"),
		"SELECT * error must name unknown lineage, got: %v", err); err != nil {
		return err
	}
	c.pass("DB SELECT * fail-closed: strict unknown-lineage plan errors before execution, no rows")

	// 4. Control: unclassified columns pass through unchanged, so the demo
	// is not blanket-redacting everything.
	result, err = executeQuery(ctx, target, "postgres", target.DatabaseName,
		"SELECT full_name, city FROM customers ORDER BY id", demoOptions(&dbquery.MaskingPlan{Version: 1, Strict: true}))
	if err != nil {
		return fmt.Errorf("control query: %w", err)
	}
	rows = rowsOf(result)
	if err := c.require(len(rows) == len(seedCustomers) && rows[0]["full_name"] == seedCustomers[0].FullName && rows[0]["city"] == seedCustomers[0].City,
		"control query changed unclassified data: %v", rows); err != nil {
		return err
	}
	c.pass("DB control: unclassified full_name/city returned unchanged")
	return nil
}

func assertHTTP(c *checker) error {
	listener := envOr("DEMO_LISTENER_URL", "http://agent:8081")
	api := envOr("DEMO_API_URL", "http://api:8080")
	reader := envOr("DEMO_READER_TOKEN", "demo-reader-token-0001")
	writer := envOr("DEMO_WRITER_TOKEN", "demo-writer-token-0001")
	client := &http.Client{Timeout: 10 * time.Second}

	for attempt := 0; attempt < 30; attempt++ {
		if resp, err := client.Get(listener + "/_curlix/healthz"); err == nil && resp.StatusCode == http.StatusOK {
			resp.Body.Close()
			break
		}
		if attempt == 29 {
			return fmt.Errorf("product HTTP listener never became ready at %s", listener)
		}
		sleep(time.Second)
	}

	// Mask: GET through the product listener returns names/cities,
	// redacted contacts.
	body, status, err := httpCallToken(client, http.MethodGet, listener+"/customers", reader)
	if err != nil {
		return err
	}
	if err := c.require(status == http.StatusOK, "HTTP mask: want 200, got %d (%s)", status, body); err != nil {
		return err
	}
	for _, secret := range []string{seedCustomers[0].Email, seedCustomers[0].SSN, seedCustomers[0].Phone} {
		if err := c.require(!strings.Contains(body, secret), "HTTP mask: raw %q leaked: %s", secret, body); err != nil {
			return err
		}
	}
	if err := c.require(strings.Contains(body, seedCustomers[0].FullName) && (strings.Contains(body, "[MASKED]") || strings.Contains(body, "[EMAIL]") || strings.Contains(body, "[REDACTED")),
		"HTTP mask: want visible name + [MASKED]/[EMAIL], got %s", body); err != nil {
		return err
	}
	c.pass("HTTP mask (product listener): GET /customers -> email/ssn/phone redacted, name visible")

	// Block + hold: neither call may reach the upstream API. The reader
	// caller is read-only (DELETE blocked); the writer caller's export
	// is held for approval.
	before, err := apiStats(client, api)
	if err != nil {
		return err
	}
	body, status, err = httpCallToken(client, http.MethodDelete, listener+"/customers/1", reader)
	if err != nil {
		return err
	}
	if err := c.require(status == http.StatusForbidden && strings.Contains(body, "blocked_by_safety_rules"),
		"HTTP block: want 403 blocked_by_safety_rules, got %d (%s)", status, body); err != nil {
		return err
	}
	c.pass("HTTP block (product listener): DELETE /customers/1 -> 403, not forwarded")

	body, status, err = httpCallToken(client, http.MethodPost, listener+"/customers/1/export", writer)
	if err != nil {
		return err
	}
	if err := c.require(status == http.StatusAccepted && strings.Contains(body, "pending_approval") && strings.Contains(body, "approval_id"),
		"HTTP hold: want 202 pending_approval, got %d (%s)", status, body); err != nil {
		return err
	}
	c.pass("HTTP hold (product listener): POST /customers/1/export -> 202 held for approval, not forwarded")

	after, err := apiStats(client, api)
	if err != nil {
		return err
	}
	if err := c.require(before == after,
		"blocked/held calls reached upstream API: before %v after %v", before, after); err != nil {
		return err
	}
	c.pass("HTTP block/hold proof: upstream export/delete counters unchanged")
	return nil
}

func httpCall(client *http.Client, method, url string) (string, int, error) {
	return httpCallToken(client, method, url, "")
}

func httpCallToken(client *http.Client, method, url, token string) (string, int, error) {
	req, err := http.NewRequest(method, url, nil)
	if err == nil && token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if err != nil {
		return "", 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("%s %s: %w", method, url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", resp.StatusCode, err
	}
	return string(raw), resp.StatusCode, nil
}

func apiStats(client *http.Client, api string) (string, error) {
	body, status, err := httpCall(client, http.MethodGet, api+"/__stats")
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("api stats: status %d (%s)", status, body)
	}
	// Normalise key order so before/after compare is stable.
	var stats map[string]any
	if err := json.Unmarshal([]byte(body), &stats); err != nil {
		return "", err
	}
	keys := make([]string, 0, len(stats))
	for k := range stats {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, stats[k]))
	}
	return strings.Join(parts, ","), nil
}
