package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestMergeTightenOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		local   LocalFloor
		central CentralConfig
		want    Effective
	}{
		"union and min": {
			LocalFloor{MaskEntities: []string{"EMAIL_ADDRESS", "us_ssn"}, HoldAt: 50, BlockAt: 90, DenyWords: []string{"Drop"}},
			CentralConfig{Version: "v2", MaskEntities: []string{"CREDIT_CARD", "EMAIL_ADDRESS"}, HoldAt: 30, BlockAt: 95, DenyWords: []string{"truncate", "drop"}},
			Effective{MaskEntities: []string{"CREDIT_CARD", "EMAIL_ADDRESS", "US_SSN"}, HoldAt: 30, BlockAt: 90, DenyWords: []string{"drop", "truncate"}},
		},
		"central never loosens": {
			LocalFloor{MaskEntities: []string{"EMAIL_ADDRESS"}, HoldAt: 20, BlockAt: 40, DenyWords: []string{"drop"}},
			CentralConfig{Version: "v3", HoldAt: 80, BlockAt: 99},
			Effective{MaskEntities: []string{"EMAIL_ADDRESS"}, HoldAt: 20, BlockAt: 40, DenyWords: []string{"drop"}},
		},
		"unset local adopts central": {
			LocalFloor{},
			CentralConfig{Version: "v1", MaskEntities: []string{"PERSON"}, HoldAt: 10, BlockAt: 60, DenyWords: []string{"grant"}},
			Effective{MaskEntities: []string{"PERSON"}, HoldAt: 10, BlockAt: 60, DenyWords: []string{"grant"}},
		},
		"unset central keeps local": {
			LocalFloor{MaskEntities: []string{"PERSON"}, HoldAt: 10, BlockAt: 60, DenyWords: []string{"grant"}},
			CentralConfig{Version: "v1"},
			Effective{MaskEntities: []string{"PERSON"}, HoldAt: 10, BlockAt: 60, DenyWords: []string{"grant"}},
		},
		"both unset stays unset, empties dropped": {
			LocalFloor{MaskEntities: []string{" ", ""}, DenyWords: []string{""}},
			CentralConfig{Version: "v1"},
			Effective{},
		},
		"block below hold: block wins in Decide": {
			LocalFloor{HoldAt: 80, BlockAt: 90},
			CentralConfig{Version: "v1", BlockAt: 70},
			Effective{HoldAt: 80, BlockAt: 70},
		},
	} {
		got := MergeTightenOnly(tc.local, tc.central)
		if strings.Join(got.MaskEntities, ",") != strings.Join(tc.want.MaskEntities, ",") ||
			strings.Join(got.DenyWords, ",") != strings.Join(tc.want.DenyWords, ",") ||
			got.HoldAt != tc.want.HoldAt || got.BlockAt != tc.want.BlockAt {
			t.Errorf("%s: MergeTightenOnly = %+v, want %+v", name, got, tc.want)
		}
	}
	if TightenThreshold(0, 0) != 0 || TightenThreshold(50, 0) != 50 ||
		TightenThreshold(0, 50) != 50 || TightenThreshold(30, 50) != 30 ||
		TightenThreshold(50, 30) != 30 {
		t.Error("TightenThreshold wrong")
	}
}

func TestValidateCentral(t *testing.T) {
	valid := CentralConfig{Version: "v1", MaskEntities: []string{"PERSON"}, HoldAt: 10, BlockAt: 60, DenyWords: []string{"drop"}}
	if err := ValidateCentral(valid); err != nil {
		t.Fatalf("valid: %v", err)
	}
	for name, mutate := range map[string]func(*CentralConfig){
		"no version":      func(c *CentralConfig) { c.Version = " " },
		"hold negative":   func(c *CentralConfig) { c.HoldAt = -1 },
		"block too high":  func(c *CentralConfig) { c.BlockAt = 101 },
		"hold above bloc": func(c *CentralConfig) { c.HoldAt, c.BlockAt = 60, 60 },
		"empty entity":    func(c *CentralConfig) { c.MaskEntities = []string{""} },
		"empty deny word": func(c *CentralConfig) { c.DenyWords = []string{" "} },
	} {
		c := valid
		mutate(&c)
		if err := ValidateCentral(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOverlay(t *testing.T) {
	ResetForTest()
	defer ResetForTest()
	if _, _, ok := Current(); ok {
		t.Fatal("Current ok before apply")
	}
	if HasMaskEntity("PERSON") {
		t.Fatal("HasMaskEntity before apply")
	}
	SetApplied(Effective{MaskEntities: []string{"PERSON"}, HoldAt: 10}, "v9")
	eff, ver, ok := Current()
	if !ok || ver != "v9" || eff.HoldAt != 10 {
		t.Fatalf("Current = %+v %q %v", eff, ver, ok)
	}
	if !HasMaskEntity(" person ") || HasMaskEntity("EMAIL_ADDRESS") {
		t.Fatal("HasMaskEntity wrong")
	}
	ResetForTest()
	if _, _, ok := Current(); ok {
		t.Fatal("Current ok after reset")
	}
}

type recorded struct {
	path string
	auth string
	body map[string]any
	raw  string
}

type fakeControlPlane struct {
	mu        sync.Mutex
	requests  []recorded
	enroll    func(w http.ResponseWriter)
	heartbeat func(w http.ResponseWriter, n int)
	heartN    int
}

func (f *fakeControlPlane) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		f.mu.Lock()
		f.requests = append(f.requests, recorded{r.URL.Path, r.Header.Get("Authorization"), body, string(raw)})
		n := f.heartN
		if r.URL.Path == "/api/fleet/heartbeat" {
			f.heartN++
		}
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/fleet/enroll":
			f.enroll(w)
		case "/api/fleet/heartbeat":
			f.heartbeat(w, n)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func newClient(url string) *Client {
	return &Client{
		Settings: Settings{URL: url, EnrollmentToken: "enroll-secret", Name: "orders-db",
			HeartbeatSeconds: 30, ConfigPull: true},
		Version:   "v1.2.3",
		Listeners: []ListenerInfo{{Name: "orders-db", Protocol: "postgres"}},
		Floor:     LocalFloor{MaskEntities: []string{"EMAIL_ADDRESS"}, HoldAt: 50, BlockAt: 90},
		Logger:    testLogger(),
	}
}

func TestEnrollAndHeartbeat(t *testing.T) {
	ResetForTest()
	defer ResetForTest()
	fake := &fakeControlPlane{
		enroll: func(w http.ResponseWriter) {
			io.WriteString(w, `{"sidecar_id":"sc-1","fleet_token":"fleet-secret","heartbeat_seconds":15,`+
				`"config":{"version":"v1","mask_entities":["PERSON"],"hold_at":30,"block_at":95,"deny_words":["drop"]}}`)
		},
		heartbeat: func(w http.ResponseWriter, n int) {
			io.WriteString(w, `{"heartbeat_seconds":99999,"config":null}`)
		},
	}
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	c := newClient(srv.URL + "/")
	if err := c.enroll(context.Background()); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if c.sidecarID != "sc-1" || c.interval != 15*time.Second || c.appliedVer != "v1" {
		t.Fatalf("after enroll: id=%q interval=%v applied=%q", c.sidecarID, c.interval, c.appliedVer)
	}
	eff, ver, ok := Current()
	if !ok || ver != "v1" || eff.HoldAt != 30 || eff.BlockAt != 90 ||
		strings.Join(eff.MaskEntities, ",") != "EMAIL_ADDRESS,PERSON" {
		t.Fatalf("overlay = %+v %q %v", eff, ver, ok)
	}
	if err := c.heartbeat(context.Background()); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if c.interval != 15*time.Second {
		t.Fatalf("out-of-range heartbeat_seconds adopted: %v", c.interval)
	}
	if len(fake.requests) != 2 {
		t.Fatalf("requests = %d", len(fake.requests))
	}
	enrollReq, heartReq := fake.requests[0], fake.requests[1]
	if enrollReq.auth != "" || enrollReq.body["enrollment_token"] != "enroll-secret" ||
		enrollReq.body["name"] != "orders-db" || enrollReq.body["version"] != "v1.2.3" {
		t.Fatalf("enroll request = %+v", enrollReq)
	}
	if heartReq.auth != "Bearer fleet-secret" || heartReq.body["sidecar_id"] != "sc-1" ||
		heartReq.body["config_version"] != "v1" || heartReq.body["status"] != "ok" {
		t.Fatalf("heartbeat request = %+v", heartReq)
	}
	// No secrets or payload data beyond the enroll token anywhere.
	if strings.Contains(heartReq.raw, "enroll-secret") || strings.Contains(enrollReq.raw, "fleet-secret") {
		t.Fatal("secret leaked into wrong payload")
	}
	for _, r := range fake.requests {
		if strings.Contains(r.raw, "upstream") || strings.Contains(r.raw, "5432") {
			t.Fatalf("payload carries upstream data: %s", r.raw)
		}
	}
}

func TestApplyConfigInvalidAndPullOff(t *testing.T) {
	ResetForTest()
	defer ResetForTest()
	c := newClient("https://control.example.com")
	c.applyConfig(nil)
	if _, _, ok := Current(); ok {
		t.Fatal("nil config applied")
	}
	c.applyConfig(&CentralConfig{Version: "v1", HoldAt: 30})
	if c.appliedVer != "v1" {
		t.Fatal("valid config not applied")
	}
	// Invalid pulled config: keep last good.
	c.applyConfig(&CentralConfig{Version: "v2", HoldAt: 500})
	if c.appliedVer != "v1" {
		t.Fatalf("invalid config replaced last good: %q", c.appliedVer)
	}
	if eff, _, _ := Current(); eff.HoldAt != 30 {
		t.Fatalf("overlay changed on invalid config: %+v", eff)
	}
	// config_pull=false ignores pulled config.
	c.Settings.ConfigPull = false
	c.applyConfig(&CentralConfig{Version: "v3", HoldAt: 10})
	if c.appliedVer != "v1" {
		t.Fatal("config applied despite config_pull=false")
	}
}

func TestPostErrors(t *testing.T) {
	ctx := context.Background()
	// Non-200, unauthorized, bad JSON, missing ids.
	for name, tc := range map[string]struct {
		enroll  func(w http.ResponseWriter)
		wantErr string
	}{
		"server error":  {func(w http.ResponseWriter) { w.WriteHeader(500); io.WriteString(w, "boom secret") }, "status 500"},
		"unauthorized":  {func(w http.ResponseWriter) { w.WriteHeader(401) }, "unauthorized"},
		"forbidden":     {func(w http.ResponseWriter) { w.WriteHeader(403) }, "unauthorized"},
		"bad json":      {func(w http.ResponseWriter) { io.WriteString(w, "{nope") }, "decode"},
		"missing token": {func(w http.ResponseWriter) { io.WriteString(w, `{"sidecar_id":"sc-1"}`) }, "missing"},
		"missing id":    {func(w http.ResponseWriter) { io.WriteString(w, `{"fleet_token":"x"}`) }, "missing"},
	} {
		fake := &fakeControlPlane{enroll: tc.enroll, heartbeat: func(w http.ResponseWriter, n int) {}}
		srv := httptest.NewServer(fake.handler())
		err := newClient(srv.URL).enroll(ctx)
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.wantErr)
		}
		if err != nil && strings.Contains(err.Error(), "boom secret") {
			t.Errorf("%s: error leaked response body", name)
		}
	}
	// Transport error (server gone) and bad URL.
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	if err := newClient(url).enroll(ctx); err == nil {
		t.Error("transport error accepted")
	}
	if err := newClient("http://exa mple.com").enroll(ctx); err == nil {
		t.Error("bad URL accepted")
	}
	// Unmarshalable request (channel) covers the marshal error branch.
	c := newClient("https://control.example.com")
	if err := c.post(ctx, "/x", "", make(chan int), &struct{}{}); err == nil {
		t.Error("marshal error accepted")
	}
}

// runClient drives Run with a fake sleep that records waits and
// cancels after maxSleeps.
func runClient(t *testing.T, c *Client, maxSleeps int) []time.Duration {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var waits []time.Duration
	c.Sleep = func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		if len(waits) >= maxSleeps {
			cancel()
			return ctx.Err()
		}
		return nil
	}
	c.Run(ctx)
	return waits
}

func TestRunEnrollFailBackoffThenHeartbeat(t *testing.T) {
	ResetForTest()
	defer ResetForTest()
	enrolls := 0
	fake := &fakeControlPlane{
		enroll: func(w http.ResponseWriter) {
			enrolls++
			if enrolls < 3 {
				w.WriteHeader(500)
				return
			}
			io.WriteString(w, `{"sidecar_id":"sc-1","fleet_token":"ft","heartbeat_seconds":20,"config":null}`)
		},
		heartbeat: func(w http.ResponseWriter, n int) {
			io.WriteString(w, `{"heartbeat_seconds":20,"config":{"version":"v2","hold_at":25}}`)
		},
	}
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	c := newClient(srv.URL)
	c.Listeners = nil // listeners() empty-slice branch
	waits := runClient(t, c, 5)
	// enroll fail (1s), enroll fail (2s), enroll ok (20s), heartbeat ok (20s), heartbeat ok -> cancel
	want := []time.Duration{time.Second, 2 * time.Second, 20 * time.Second, 20 * time.Second, 20 * time.Second}
	if len(waits) != len(want) {
		t.Fatalf("waits = %v", waits)
	}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits = %v, want %v", waits, want)
		}
	}
	if c.appliedVer != "v2" {
		t.Fatalf("appliedVer = %q", c.appliedVer)
	}
}

func TestRunHeartbeatUnauthorizedReenrollsAndLinkLossKeepsLastGood(t *testing.T) {
	ResetForTest()
	defer ResetForTest()
	enrolls := 0
	fake := &fakeControlPlane{
		enroll: func(w http.ResponseWriter) {
			enrolls++
			io.WriteString(w, `{"sidecar_id":"sc-1","fleet_token":"ft","heartbeat_seconds":10,`+
				`"config":{"version":"v1","hold_at":30}}`)
		},
		heartbeat: func(w http.ResponseWriter, n int) {
			switch n {
			case 0:
				w.WriteHeader(401) // dead token -> re-enroll
			case 1:
				w.WriteHeader(503) // link loss: keep last good, backoff
			default:
				io.WriteString(w, `{"heartbeat_seconds":10,"config":null}`)
			}
		},
	}
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	c := newClient(srv.URL)
	waits := runClient(t, c, 6)
	// enroll ok(10s) hb401(1s) enroll ok(10s) hb503(1s backoff) hb ok(10s) hb ok->cancel
	want := []time.Duration{10 * time.Second, time.Second, 10 * time.Second, time.Second, 10 * time.Second, 10 * time.Second}
	if len(waits) != len(want) {
		t.Fatalf("waits = %v", waits)
	}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits = %v, want %v", waits, want)
		}
	}
	if enrolls != 2 {
		t.Fatalf("enrolls = %d, want 2 (initial + re-enroll)", enrolls)
	}
	if eff, ver, ok := Current(); !ok || ver != "v1" || eff.HoldAt != 30 {
		t.Fatalf("last good lost: %+v %q %v", eff, ver, ok)
	}
}

func TestRunBackoffCapsAndDefaults(t *testing.T) {
	ResetForTest()
	defer ResetForTest()
	fake := &fakeControlPlane{
		enroll:    func(w http.ResponseWriter) { w.WriteHeader(500) },
		heartbeat: func(w http.ResponseWriter, n int) {},
	}
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()
	// Nil Logger/HTTP/Sleep defaults are covered separately; here
	// drive enough failures to hit the backoff cap.
	c := newClient(srv.URL)
	waits := runClient(t, c, 12)
	if waits[len(waits)-1] != maxBackoff {
		t.Fatalf("backoff not capped: %v", waits)
	}
	// Default sleep: returns on timer and on cancel.
	c2 := &Client{}
	if err := c2.sleep(context.Background(), time.Millisecond); err != nil {
		t.Fatalf("default sleep: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c2.sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("default sleep cancel: %v", err)
	}
	if c2.logger() == nil || c2.httpClient() == nil {
		t.Fatal("defaults nil")
	}
	c2.Logger = testLogger()
	c2.HTTP = srv.Client()
	if c2.logger() != c2.Logger || c2.httpClient() != c2.HTTP {
		t.Fatal("injected seams not used")
	}
}
