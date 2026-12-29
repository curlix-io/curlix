package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func setupTest(t *testing.T) *bytes.Buffer {
	t.Helper()
	out := &bytes.Buffer{}
	origOut, origAttempts, origSleep := stdout, stubWaitAttempts, sleep
	origLogOut, origLogFlags := log.Writer(), log.Flags()
	stdout = out
	log.SetOutput(out)
	log.SetFlags(0)
	t.Cleanup(func() {
		stdout, stubWaitAttempts, sleep = origOut, origAttempts, origSleep
		log.SetOutput(origLogOut)
		log.SetFlags(origLogFlags)
	})
	return out
}

// stubLLM mimics stub_llm_server.py: classify from the prompt's field path.
func stubLLM(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Prompt string `json:"prompt"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode prompt: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		field := ""
		for _, line := range strings.Split(body.Prompt, "\n") {
			if strings.HasPrefix(line, "Field path: ") {
				field = strings.TrimPrefix(line, "Field path: ")
			}
		}
		category, profile, confidence := "none", "", 0.15
		switch {
		case strings.Contains(field, "email"):
			category, profile, confidence = "email_fields", "full_redact", 0.97
		case strings.Contains(field, "ssn"):
			category, profile, confidence = "ssn_fields", "full_redact", 0.95
		case field == "dob":
			category, profile, confidence = "dob_fields", "full_redact", 0.88
		}
		json.NewEncoder(w).Encode(map[string]any{
			"category": category, "profile": profile,
			"confidence": confidence, "rationale": "stub",
		})
	}))
}

func TestRunAgainstStubLLM(t *testing.T) {
	setupTest(t)
	srv := stubLLM(t)
	defer srv.Close()

	var out bytes.Buffer
	run(srv.URL, &out)
	got := out.String()
	for _, want := range []string{
		"FIELD", "WITHOUT AI", "WITH AI",
		"org:pg:appdb:users.email", "email_fields",
		"org:pg:appdb:users.ssn_last4", "ssn_fields",
		"org:pg:appdb:users.dob", "dob_fields",
		"org:pg:appdb:archive_users.email",
		"org:pg:appdb:users.display_name", "no proposal",
		"Without AI classifier: 1/5 fields covered",
		"With AI classifier:    4/5 fields covered",
		"Source=proposed",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("run output missing %q:\n%s", want, got)
		}
	}
}

func TestRunWithUnreachableStub(t *testing.T) {
	out := setupTest(t)
	stubWaitAttempts = 2
	var sleeps []time.Duration
	sleep = func(d time.Duration) { sleeps = append(sleeps, d) }

	var table bytes.Buffer
	run("http://127.0.0.1:1", &table)
	if !strings.Contains(out.String(), "did not respond to a health probe") {
		t.Fatalf("expected stub warning, log:\n%s", out)
	}
	if len(sleeps) != 2 {
		t.Fatalf("wait sleeps = %v, want 2 attempts", sleeps)
	}
	// Baseline still covers the one email-shaped queried field; AI none.
	if !strings.Contains(table.String(), "Without AI classifier: 1/5") ||
		!strings.Contains(table.String(), "With AI classifier:    0/5") {
		t.Fatalf("table:\n%s", table.String())
	}
}

func TestWaitForStubRetriesThenSucceeds(t *testing.T) {
	out := setupTest(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"category": "none", "profile": "", "confidence": 0.15, "rationale": "ok",
		})
	}))
	defer srv.Close()
	stubWaitAttempts = 5
	sleep = func(time.Duration) {}
	waitForStub(context.Background(), srv.URL)
	if calls.Load() != 3 {
		t.Fatalf("health probes = %d, want 3", calls.Load())
	}
	if strings.Contains(out.String(), "did not respond") {
		t.Fatalf("unexpected warning:\n%s", out)
	}
}

func TestEndpointFromEnvAndMain(t *testing.T) {
	out := setupTest(t)
	srv := stubLLM(t)
	defer srv.Close()

	orig, had := os.LookupEnv("STUB_LLM_ENDPOINT")
	os.Unsetenv("STUB_LLM_ENDPOINT")
	t.Cleanup(func() {
		if had {
			os.Setenv("STUB_LLM_ENDPOINT", orig)
		} else {
			os.Unsetenv("STUB_LLM_ENDPOINT")
		}
	})
	if got := endpointFromEnv(); got != "http://stub-llm:8090" {
		t.Fatalf("default endpoint = %q", got)
	}
	t.Setenv("STUB_LLM_ENDPOINT", srv.URL)
	if got := endpointFromEnv(); got != srv.URL {
		t.Fatalf("env endpoint = %q", got)
	}
	main()
	if !strings.Contains(out.String(), "With AI classifier:    4/5 fields covered") {
		t.Fatalf("main output:\n%s", out)
	}
}

func TestFakeSampler(t *testing.T) {
	s := &fakeSampler{data: map[string][]string{
		"obj|email": {"a@example.com", "b@example.com", "c@example.com"},
	}}
	if got, ok := s.Sample(context.Background(), "obj", "missing", 10); ok || got != nil {
		t.Fatalf("missing field = %v, %v", got, ok)
	}
	got, ok := s.Sample(context.Background(), "obj", "email", 2)
	if !ok || len(got) != 2 || got[0] != "a@example.com" {
		t.Fatalf("truncated sample = %v, %v", got, ok)
	}
	got, ok = s.Sample(context.Background(), "obj", "email", 10)
	if !ok || len(got) != 3 {
		t.Fatalf("full sample = %v, %v", got, ok)
	}
}

func TestBaselineDetect(t *testing.T) {
	cases := []struct {
		samples []string
		want    string
		ok      bool
	}{
		{[]string{"alice@example.com"}, "email_fields", true},
		{[]string{"123-45-6789"}, "ssn_fields", true},
		{[]string{"555-123-4567"}, "phone_fields", true},
		{[]string{"6789", "1990-05-14"}, "", false},
		{nil, "", false},
		// First matching sample wins, in sample order.
		{[]string{"123-45-6789", "alice@example.com"}, "ssn_fields", true},
	}
	for _, tc := range cases {
		got, ok := baselineDetect(tc.samples)
		if got != tc.want || ok != tc.ok {
			t.Errorf("baselineDetect(%v) = %q, %v; want %q, %v", tc.samples, got, ok, tc.want, tc.ok)
		}
	}
}
