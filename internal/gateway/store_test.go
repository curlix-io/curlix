package gateway_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/gateway"
)

func TestNoopStore(t *testing.T) {
	var s gateway.NoopStore
	id, err := s.SessionStarted(context.Background(), gateway.SessionRecord{})
	if id != "" || err != nil {
		t.Fatalf("noop start = (%q,%v)", id, err)
	}
	if err := s.SessionEnded(context.Background(), "x", gateway.SessionResult{}); err != nil {
		t.Fatalf("noop end = %v", err)
	}
	if err := s.SessionTranscript(context.Background(), "x", gateway.TranscriptChunks{}); err != nil {
		t.Fatalf("noop transcript = %v", err)
	}
}

func TestHTTPStoreReportsLifecycle(t *testing.T) {
	var (
		mu        sync.Mutex
		startBody gateway.SessionRecord
		endBody   gateway.SessionResult
		closePath string
		authSeen  string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		authSeen = r.Header.Get("Authorization")
		switch {
		case r.URL.Path == gateway.DefaultSessionPath && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&startBody)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"sess-123"}`)
		case r.Method == http.MethodPost && len(r.URL.Path) > len(gateway.DefaultSessionPath+"/"):
			closePath = r.URL.Path
			_ = json.NewDecoder(r.Body).Decode(&endBody)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	store := gateway.NewHTTPStore(srv.URL, "", "secret-token")
	id, err := store.SessionStarted(context.Background(), gateway.SessionRecord{
		AgentID: "a1", OrgID: "org1", Target: "db", DBType: "postgres",
		ResourceRoleID: "role-1", ActorEmail: "owner@example.com",
		StartedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if id != "sess-123" {
		t.Fatalf("session id = %q", id)
	}
	if err := store.SessionEnded(context.Background(), id, gateway.SessionResult{
		EndedAt: time.Now().UTC(), BytesUp: 10, BytesDown: 2048, Status: "executed",
	}); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if startBody.Target != "db" || startBody.OrgID != "org1" || startBody.DBType != "postgres" {
		t.Fatalf("start body wrong: %+v", startBody)
	}
	if startBody.ResourceRoleID != "role-1" || startBody.ActorEmail != "owner@example.com" {
		t.Fatalf("attribution not serialized: %+v", startBody)
	}
	if closePath != gateway.DefaultSessionPath+"/sess-123/close" {
		t.Fatalf("close path = %q", closePath)
	}
	if endBody.BytesDown != 2048 || endBody.Status != "executed" {
		t.Fatalf("end body wrong: %+v", endBody)
	}
	if authSeen != "Bearer secret-token" {
		t.Fatalf("auth header = %q", authSeen)
	}
}

func TestHTTPStoreSessionTranscript(t *testing.T) {
	var mu sync.Mutex
	var gotPath string
	var gotBody gateway.TranscriptChunks
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	store := gateway.NewHTTPStore(srv.URL, "", "")
	err := store.SessionTranscript(context.Background(), "sess-1", gateway.TranscriptChunks{
		OrgID: "org1", Truncated: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotPath != gateway.DefaultSessionPath+"/sess-1/transcript" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotBody.OrgID != "org1" || !gotBody.Truncated {
		t.Fatalf("body = %+v", gotBody)
	}
}

func TestHTTPStoreSessionTranscriptEmptyIDSkips(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	defer srv.Close()
	store := gateway.NewHTTPStore(srv.URL, "", "")
	if err := store.SessionTranscript(context.Background(), "", gateway.TranscriptChunks{}); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("expected an empty session id to skip the control-plane call")
	}
}

func TestHTTPStoreEndedNoIDSkips(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	defer srv.Close()
	store := gateway.NewHTTPStore(srv.URL, "", "")
	if err := store.SessionEnded(context.Background(), "", gateway.SessionResult{}); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("close with empty id should not hit the control plane")
	}
}

func TestHTTPStoreTransportError(t *testing.T) {
	store := gateway.NewHTTPStore("http://127.0.0.1:1", "", "") // nothing listening: connect fails
	if _, err := store.SessionStarted(context.Background(), gateway.SessionRecord{}); err == nil {
		t.Fatal("expected a transport-level error")
	}
}

func TestHTTPStoreDecodeErrorOnMalformedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `not json`)
	}))
	defer srv.Close()

	store := gateway.NewHTTPStore(srv.URL, "", "")
	if _, err := store.SessionStarted(context.Background(), gateway.SessionRecord{}); err == nil {
		t.Fatal("expected a decode error for a malformed response body")
	}
}

func TestHTTPStoreSurfacesErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	store := gateway.NewHTTPStore(srv.URL, "", "")
	if _, err := store.SessionStarted(context.Background(), gateway.SessionRecord{}); err == nil {
		t.Fatal("expected error on 500")
	}
}

func TestHTTPStoreReplayEvent(t *testing.T) {
	var mu sync.Mutex
	var gotPath, gotAuth string
	var gotBody gateway.ReplayEvent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	store := gateway.NewHTTPStore(srv.URL, "", "secret-token")
	masked := int64(2)
	err := store.ReplayEvent(context.Background(), "sess-1", gateway.ReplayEvent{
		OrganizationID: "org1", Kind: "masked", Path: "agent",
		ActorID: "a1", ActorType: "service", Protocol: "postgres",
		Masked: true, MaskedCellCount: &masked,
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotPath != gateway.DefaultSessionPath+"/sess-1/replay/events" {
		t.Fatalf("path = %q", gotPath)
	}
	if gateway.DefaultSessionPath != "/api/v1/sessions/native" {
		t.Fatalf("default session path = %q", gateway.DefaultSessionPath)
	}
	// Replay ingest is service-authenticated just like lifecycle writes. The bearer token is
	// transport authentication, not replay payload data; it must be present for the request to
	// reach the control plane. Do not confuse this with masking of event contents.
	if gotAuth != "Bearer secret-token" {
		t.Fatalf("auth = %q", gotAuth)
	}
	if gotBody.OrganizationID != "org1" || gotBody.Kind != "masked" || gotBody.Path != "agent" ||
		gotBody.MaskedCellCount == nil || *gotBody.MaskedCellCount != 2 {
		t.Fatalf("body = %+v", gotBody)
	}
	if err := store.ReplayEvent(context.Background(), "", gateway.ReplayEvent{}); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPStoreEscapesSessionIDInPath(t *testing.T) {
	var mu sync.Mutex
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		uris = append(uris, r.RequestURI)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	store := gateway.NewHTTPStore(srv.URL, "", "")
	// A hostile or corrupt session id must stay one path segment: it
	// must not traverse to another control-plane route.
	if err := store.SessionEnded(context.Background(), "../../admin", gateway.SessionResult{}); err != nil {
		t.Fatal(err)
	}
	if err := store.SessionTranscript(context.Background(), "../../admin", gateway.TranscriptChunks{}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(uris) != 2 {
		t.Fatalf("requests = %v", uris)
	}
	for _, uri := range uris {
		if !strings.Contains(uri, "..%2F..%2Fadmin") || strings.Contains(uri, "/../../") {
			t.Fatalf("session id not escaped as one segment: %q", uri)
		}
	}
}

func TestHTTPStoreOversizedResponseFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"`+strings.Repeat("x", 200_000)+`"}`)
	}))
	defer srv.Close()
	store := gateway.NewHTTPStore(srv.URL, "", "")
	if _, err := store.SessionStarted(context.Background(), gateway.SessionRecord{}); err == nil {
		t.Fatal("oversized control-plane response must fail closed, not decode unbounded")
	}
}
