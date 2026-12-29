package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/agent/dbquery"
)

func covDemoSeams(t *testing.T) (*bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	out, errOut := &bytes.Buffer{}, &bytes.Buffer{}
	origOut, origErr, origSleep := stdout, stderr, sleep
	stdout, stderr = out, errOut
	sleep = func(time.Duration) {}
	t.Cleanup(func() { stdout, stderr, sleep = origOut, origErr, origSleep })
	return out, errOut
}

func TestCoverage100RunAndServeAPI(t *testing.T) {
	out, errOut := covDemoSeams(t)
	if run(nil) != 2 || !strings.Contains(errOut.String(), "usage:") {
		t.Fatalf("usage run: %q", errOut.String())
	}
	if run([]string{"nope"}) != 2 || !strings.Contains(errOut.String(), "unknown subcommand") {
		t.Fatalf("unknown run: %q", errOut.String())
	}
	// main() wiring through seams.
	origExit, origArgs := exitProcess, osArgs
	code := -1
	exitProcess = func(c int) { code = c }
	osArgs = []string{"curlix-demo"}
	t.Cleanup(func() { exitProcess, osArgs = origExit, origArgs })
	main()
	if code != 2 {
		t.Fatalf("main exit %d", code)
	}

	// serve-api: capture mux, exercise every endpoint, then error path.
	origListen := listenAndServe
	t.Cleanup(func() { listenAndServe = origListen })
	var mux http.Handler
	listenAndServe = func(addr string, h http.Handler) error { mux = h; return nil }
	t.Setenv("DEMO_API_LISTEN", "127.0.0.1:0")
	if run([]string{"serve-api"}) != 0 || mux == nil {
		t.Fatal("serve-api run failed")
	}
	if !strings.Contains(out.String(), "listening on") {
		t.Fatalf("serve output %q", out.String())
	}
	call := func(method, path string) (int, string) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec.Code, rec.Body.String()
	}
	if code, body := call("GET", "/healthz"); code != 200 || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("healthz %d %s", code, body)
	}
	if code, body := call("GET", "/customers"); code != 200 || !strings.Contains(body, seedCustomers[0].Email) {
		t.Fatalf("customers %d %s", code, body)
	}
	if code, _ := call("DELETE", "/customers/1"); code != 200 {
		t.Fatalf("delete %d", code)
	}
	if code, _ := call("POST", "/customers/1/export"); code != 200 {
		t.Fatalf("export %d", code)
	}
	if code, body := call("GET", "/__stats"); code != 200 || !strings.Contains(body, `"exports":1`) || !strings.Contains(body, `"deletes":1`) {
		t.Fatalf("stats %d %s", code, body)
	}
	listenAndServe = func(string, http.Handler) error { return errors.New("listen boom") }
	if run([]string{"serve-api"}) != 1 || !strings.Contains(errOut.String(), "curlix-demo FAIL") {
		t.Fatalf("serve error run: %q", errOut.String())
	}
	// envOr: set, blank, unset.
	t.Setenv("DEMO_X", " value ")
	if envOr("DEMO_X", "fallback") != "value" {
		t.Fatal("envOr set")
	}
	t.Setenv("DEMO_X", "  ")
	if envOr("DEMO_X", "fallback") != "fallback" || envOr("DEMO_UNSET_X", "fallback") != "fallback" {
		t.Fatal("envOr fallback")
	}
}

func covRows(rows []map[string]any) map[string]any {
	return map[string]any{"results": map[string]any{"data": rows}}
}

func covAliasRows() []map[string]any {
	rows := make([]map[string]any, len(seedCustomers))
	for i, c := range seedCustomers {
		rows[i] = map[string]any{"full_name": c.FullName, "contact": "[REDACTED]", "tax_id": "[REDACTED]"}
	}
	return rows
}

func covTransformResult() map[string]any {
	rows := make([]map[string]any, len(seedCustomers))
	for i := range seedCustomers {
		rows[i] = map[string]any{"contact_upper": "[REDACTED]", "tax_tail": "[REDACTED]", "contact_b64": "[REDACTED]"}
	}
	r := covRows(rows)
	r["masking_stats"] = map[string]any{"plan_applied": true, "outputs_masked": 3}
	return r
}

// covExecute returns a fake executeQuery; mutate adjusts per-query results.
func covExecute(t *testing.T, mutate func(query string, result map[string]any, err error) (map[string]any, error)) {
	t.Helper()
	orig := executeQuery
	t.Cleanup(func() { executeQuery = orig })
	readyAttempts := 0
	executeQuery = func(_ context.Context, _ dbquery.Target, _, _, query string, _ dbquery.Options) (map[string]any, error) {
		var result map[string]any
		var err error
		switch {
		case strings.HasPrefix(query, "SELECT 1"):
			readyAttempts++
			if readyAttempts == 1 {
				err = errors.New("not ready")
			}
			result = covRows(nil)
		case strings.Contains(query, "contact_upper"):
			result = covTransformResult()
		case strings.Contains(query, "AS contact"):
			result = covRows(covAliasRows())
		case strings.HasPrefix(query, "SELECT *"):
			err = errors.New("unknown lineage over classified sources")
		default: // control
			rows := make([]map[string]any, len(seedCustomers))
			for i, c := range seedCustomers {
				rows[i] = map[string]any{"full_name": c.FullName, "city": c.City}
			}
			result = covRows(rows)
		}
		if mutate != nil {
			return mutate(query, result, err)
		}
		return result, err
	}
}

func TestCoverage100AssertDatabase(t *testing.T) {
	covDemoSeams(t)
	covExecute(t, nil)
	c := &checker{}
	if err := assertDatabase(c); err != nil {
		t.Fatal(err)
	}
	if c.step != 4 {
		t.Fatalf("steps %d", c.step)
	}
	// Target/options from env.
	t.Setenv("DEMO_DB_NAME", "db1")
	t.Setenv("DEMO_DB_HOST", "h:1")
	t.Setenv("DEMO_DB_USER", "u1")
	t.Setenv("DEMO_DB_PASSWORD", "p1")
	if target := demoTarget(); target.DatabaseName != "db1" || target.Host != "h:1" || target.User != "u1" || target.Password != "p1" {
		t.Fatalf("target %+v", target)
	}
	if opts := demoOptions(nil); !opts.ApplyPII || !opts.EnforceReadOnly || opts.Masker == nil {
		t.Fatalf("options %+v", opts)
	}
	// rowsOf / rawAbsent / checker cases.
	if rowsOf(map[string]any{}) != nil {
		t.Fatal("rowsOf empty")
	}
	if err := rawAbsent(c, "x", map[string]any{"a": make(chan int)}, "s"); err == nil {
		t.Fatal("rawAbsent marshal error")
	}
	if err := c.require(false, "boom %d", 1); err == nil {
		t.Fatal("require false")
	}
}

func TestCoverage100AssertDatabaseFailures(t *testing.T) {
	covDemoSeams(t)
	cases := map[string]func(query string, result map[string]any, err error) (map[string]any, error){
		"never ready": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.HasPrefix(q, "SELECT 1") {
				return nil, errors.New("down")
			}
			return r, err
		},
		"alias error": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.Contains(q, "AS contact,") {
				return nil, errors.New("alias boom")
			}
			return r, err
		},
		"alias count": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.Contains(q, "AS contact,") {
				return covRows(covAliasRows()[:1]), nil
			}
			return r, err
		},
		"alias unmasked": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.Contains(q, "AS contact,") {
				rows := covAliasRows()
				rows[0]["contact"] = "raw"
				return covRows(rows), nil
			}
			return r, err
		},
		"alias name changed": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.Contains(q, "AS contact,") {
				rows := covAliasRows()
				rows[0]["full_name"] = "Changed Name"
				return covRows(rows), nil
			}
			return r, err
		},
		"alias raw leak": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.Contains(q, "AS contact,") {
				rows := covAliasRows()
				rows[0]["city"] = seedCustomers[0].Email
				return covRows(rows), nil
			}
			return r, err
		},
		"transform error": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.Contains(q, "contact_upper") {
				return nil, errors.New("transform boom")
			}
			return r, err
		},
		"transform count": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.Contains(q, "contact_upper") {
				return covRows(nil), nil
			}
			return r, err
		},
		"transform unmasked": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.Contains(q, "contact_upper") {
				r["results"].(map[string]any)["data"].([]map[string]any)[0]["tax_tail"] = "6789"
			}
			return r, err
		},
		"transform leak": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.Contains(q, "contact_upper") {
				r["results"].(map[string]any)["data"].([]map[string]any)[0]["city"] = "6789"
			}
			return r, err
		},
		"transform stats": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.Contains(q, "contact_upper") {
				r["masking_stats"] = map[string]any{"plan_applied": false}
			}
			return r, err
		},
		"star no error": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.HasPrefix(q, "SELECT *") {
				return covRows(nil), nil
			}
			return r, err
		},
		"star wrong error": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.HasPrefix(q, "SELECT *") {
				return nil, errors.New("other failure")
			}
			return r, err
		},
		"control error": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.Contains(q, "full_name, city") {
				return nil, errors.New("control boom")
			}
			return r, err
		},
		"control changed": func(q string, r map[string]any, err error) (map[string]any, error) {
			if strings.Contains(q, "full_name, city") {
				return covRows(nil), nil
			}
			return r, err
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			covExecute(t, mutate)
			if err := assertDatabase(&checker{}); err == nil {
				t.Fatalf("%s must fail", name)
			}
		})
	}
}

type covListener struct {
	healthStatus int
	maskStatus   int
	maskBody     string
	deleteStatus int
	deleteBody   string
	exportStatus int
	exportBody   string
	dropMask     bool
	dropDelete   bool
	dropExport   bool
}

func (l *covListener) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		drop := func() {
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					conn.Close()
				}
			}
		}
		switch {
		case r.URL.Path == "/_curlix/healthz":
			w.WriteHeader(l.healthStatus)
		case r.Method == http.MethodGet && r.URL.Path == "/customers":
			if l.dropMask {
				drop()
				return
			}
			w.WriteHeader(l.maskStatus)
			_, _ = io.WriteString(w, l.maskBody)
		case r.Method == http.MethodDelete:
			if l.dropDelete {
				drop()
				return
			}
			w.WriteHeader(l.deleteStatus)
			_, _ = io.WriteString(w, l.deleteBody)
		case r.Method == http.MethodPost:
			if l.dropExport {
				drop()
				return
			}
			w.WriteHeader(l.exportStatus)
			_, _ = io.WriteString(w, l.exportBody)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func covGoodListener() *covListener {
	return &covListener{
		healthStatus: 200, maskStatus: 200,
		maskBody:     `{"customers":[{"full_name":"` + seedCustomers[0].FullName + `","email":"[REDACTED]"}]}`,
		deleteStatus: 403, deleteBody: `{"error":"blocked_by_safety_rules"}`,
		exportStatus: 202, exportBody: `{"status":"pending_approval","approval_id":"a1"}`,
	}
}

func covHTTPEnv(t *testing.T, listener *covListener, statsBodies []string) {
	t.Helper()
	ls := httptest.NewServer(listener.handler())
	t.Cleanup(ls.Close)
	statsCalls := 0
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := statsBodies[len(statsBodies)-1]
		if statsCalls < len(statsBodies) {
			body = statsBodies[statsCalls]
		}
		statsCalls++
		if strings.HasPrefix(body, "STATUS:") {
			w.WriteHeader(500)
			body = strings.TrimPrefix(body, "STATUS:")
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(api.Close)
	t.Setenv("DEMO_LISTENER_URL", ls.URL)
	t.Setenv("DEMO_API_URL", api.URL)
	t.Setenv("DEMO_READER_TOKEN", "reader")
	t.Setenv("DEMO_WRITER_TOKEN", "writer")
}

func TestCoverage100AssertHTTPAndRunAssertions(t *testing.T) {
	out, _ := covDemoSeams(t)
	covHTTPEnv(t, covGoodListener(), []string{`{"exports":0,"deletes":0}`})
	c := &checker{}
	if err := assertHTTP(c); err != nil {
		t.Fatal(err)
	}
	if c.step != 4 {
		t.Fatalf("steps %d", c.step)
	}
	// Full runAssertions success through run().
	covExecute(t, nil)
	if run([]string{"assert"}) != 0 || !strings.Contains(out.String(), "curlix-demo OK") {
		t.Fatalf("assert run output %q", out.String())
	}
}

func TestCoverage100AssertHTTPFailures(t *testing.T) {
	covDemoSeams(t)
	stats := `{"exports":0,"deletes":0}`
	cases := map[string]func(l *covListener) []string{
		"never ready": func(l *covListener) []string { l.healthStatus = 500; return []string{stats} },
		"mask drop":   func(l *covListener) []string { l.dropMask = true; return []string{stats} },
		"mask status": func(l *covListener) []string { l.maskStatus = 500; return []string{stats} },
		"mask leak": func(l *covListener) []string {
			l.maskBody = seedCustomers[0].Email
			return []string{stats}
		},
		"mask missing": func(l *covListener) []string { l.maskBody = `{}`; return []string{stats} },
		"stats before": func(l *covListener) []string { return []string{"STATUS:boom"} },
		"delete drop":  func(l *covListener) []string { l.dropDelete = true; return []string{stats} },
		"delete status": func(l *covListener) []string {
			l.deleteStatus = 200
			return []string{stats}
		},
		"export drop": func(l *covListener) []string { l.dropExport = true; return []string{stats} },
		"export status": func(l *covListener) []string {
			l.exportStatus = 200
			return []string{stats}
		},
		"stats after": func(l *covListener) []string { return []string{stats, "STATUS:boom"} },
		"counters changed": func(l *covListener) []string {
			return []string{stats, `{"exports":1,"deletes":0}`}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			l := covGoodListener()
			covHTTPEnv(t, l, mutate(l))
			if err := assertHTTP(&checker{}); err == nil {
				t.Fatalf("%s must fail", name)
			}
		})
	}
	// runAssertions failure paths: database, then HTTP.
	covExecute(t, func(q string, r map[string]any, err error) (map[string]any, error) {
		return nil, errors.New("down")
	})
	if err := runAssertions(); err == nil {
		t.Fatal("runAssertions db failure")
	}
	covExecute(t, nil)
	l := covGoodListener()
	l.healthStatus = 500
	covHTTPEnv(t, l, []string{stats})
	if err := runAssertions(); err == nil {
		t.Fatal("runAssertions http failure")
	}
}

type covTransport struct{ resp *http.Response }

func (tr covTransport) RoundTrip(*http.Request) (*http.Response, error) { return tr.resp, nil }

type covErrReader struct{}

func (covErrReader) Read([]byte) (int, error) { return 0, errors.New("read boom") }
func (covErrReader) Close() error             { return nil }

func TestCoverage100HTTPCallAndStats(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/__stats" {
			_, _ = io.WriteString(w, `{"exports":2,"deletes":1}`)
			return
		}
		_, _ = io.WriteString(w, "auth="+r.Header.Get("Authorization"))
	}))
	defer srv.Close()
	client := srv.Client()
	if body, status, err := httpCall(client, "GET", srv.URL); err != nil || status != 200 || body != "auth=" {
		t.Fatalf("httpCall %q %d %v", body, status, err)
	}
	if body, _, err := httpCallToken(client, "GET", srv.URL, "tok"); err != nil || body != "auth=Bearer tok" {
		t.Fatalf("httpCallToken %q %v", body, err)
	}
	if _, _, err := httpCallToken(client, "BAD METHOD", srv.URL, "tok"); err == nil {
		t.Fatal("bad method must error")
	}
	if _, _, err := httpCall(client, "GET", "http://127.0.0.1:1/"); err == nil {
		t.Fatal("unreachable must error")
	}
	badBody := &http.Client{Transport: covTransport{resp: &http.Response{
		StatusCode: 200, Header: make(http.Header), Body: covErrReader{},
	}}}
	if _, status, err := httpCall(badBody, "GET", "http://example.invalid/"); err == nil || status != 200 {
		t.Fatalf("body read error status=%d err=%v", status, err)
	}
	if got, err := apiStats(client, srv.URL); err != nil || got != "deletes=1,exports=2" {
		t.Fatalf("apiStats %q %v", got, err)
	}
	if _, err := apiStats(client, "http://127.0.0.1:1"); err == nil {
		t.Fatal("apiStats unreachable")
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("bad") == "json" {
			_, _ = io.WriteString(w, "{bad")
			return
		}
		w.WriteHeader(500)
		_, _ = io.WriteString(w, "boom")
	}))
	defer bad.Close()
	if _, err := apiStats(bad.Client(), bad.URL); err == nil {
		t.Fatal("apiStats status")
	}
	// apiStats appends /__stats; bad-json via query is unreachable there,
	// so serve bad JSON on every path.
	badJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "{bad")
	}))
	defer badJSON.Close()
	if _, err := apiStats(badJSON.Client(), badJSON.URL); err == nil {
		t.Fatal("apiStats bad json")
	}
}
