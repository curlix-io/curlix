package recordingui

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/recording"
)

type fakeStore struct {
	sessions []recording.SessionInfo
	events   []recording.Event
	err      error
}

func (f fakeStore) List() ([]recording.SessionInfo, error) { return f.sessions, f.err }
func (f fakeStore) Replay(string) ([]recording.Event, error) {
	return f.events, f.err
}
func (f fakeStore) Verify(string) error { return f.err }

func authToken(r *http.Request) bool {
	return r.Header.Get("Authorization") == "Bearer secret-token-123"
}

func do(h http.Handler, method, path, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestUIAuthAndPages(t *testing.T) {
	store := fakeStore{
		sessions: []recording.SessionInfo{{SessionID: "s1", Actor: "alice", Resource: "db", Events: 1}},
		events: []recording.Event{{Seq: 1, SessionID: "s1", Actor: "alice",
			Summary: "email [REDACTED:EMAIL_ADDRESS]", Decision: "allow", Hash: "abc"}},
	}
	h := Handler(store, authToken)
	if rec := do(h, "GET", basePath, ""); rec.Code != http.StatusUnauthorized ||
		!strings.Contains(rec.Body.String(), "Approver token") {
		t.Fatalf("unauth: %d %s", rec.Code, rec.Body)
	}
	rec := do(h, "GET", basePath, "secret-token-123")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "s1") ||
		strings.Contains(rec.Body.String(), "http://") && strings.Contains(rec.Body.String(), "src=") {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("csp %q", csp)
	}
	rec = do(h, "GET", basePath+"/s1", "secret-token-123")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "[REDACTED:EMAIL_ADDRESS]") {
		t.Fatalf("replay: %d %s", rec.Code, rec.Body)
	}
	rec = do(h, "GET", basePath+"/s1/verify", "secret-token-123")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "verified") {
		t.Fatalf("verify: %d %s", rec.Code, rec.Body)
	}
	if rec := do(h, "POST", basePath, "secret-token-123"); rec.Code != http.StatusNotFound {
		t.Fatalf("method: %d", rec.Code)
	}
}

func TestUILoginCookie(t *testing.T) {
	h := Handler(fakeStore{}, authToken)
	form := url.Values{"token": {"secret-token-123"}}
	req := httptest.NewRequest("POST", basePath+"/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].Name != CookieName {
		t.Fatalf("cookie %+v", cookies)
	}
	req = httptest.NewRequest("GET", basePath, nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "No recorded sessions") {
		t.Fatalf("cookie list: %d %s", rec.Code, rec.Body)
	}
	// Bad token and empty token.
	for _, tok := range []string{"wrong", ""} {
		form = url.Values{"token": {tok}}
		req = httptest.NewRequest("POST", basePath+"/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("bad login %q: %d", tok, rec.Code)
		}
	}
	// Malformed form.
	req = httptest.NewRequest("POST", basePath+"/login", strings.NewReader("%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed form: %d", rec.Code)
	}
	// Nil auth: login and pages both refuse.
	h = Handler(fakeStore{}, nil)
	if rec := do(h, "GET", basePath, "x"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("nil auth: %d", rec.Code)
	}
	form = url.Values{"token": {"x"}}
	req = httptest.NewRequest("POST", basePath+"/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("nil auth login: %d", rec.Code)
	}
}

func TestUIStoreErrorsAndDisabled(t *testing.T) {
	boom := errors.New("boom")
	h := Handler(fakeStore{err: boom}, authToken)
	if rec := do(h, "GET", basePath, "secret-token-123"); rec.Code != http.StatusInternalServerError {
		t.Fatalf("list err: %d", rec.Code)
	}
	if rec := do(h, "GET", basePath+"/s1", "secret-token-123"); rec.Code != http.StatusNotFound {
		t.Fatalf("replay err: %d", rec.Code)
	}
	if rec := do(h, "GET", basePath+"/s1/verify", "secret-token-123"); rec.Code != http.StatusConflict {
		t.Fatalf("verify err: %d", rec.Code)
	}
	h = Handler(nil, authToken)
	if rec := do(h, "GET", basePath, "secret-token-123"); rec.Code != http.StatusNotFound ||
		!strings.Contains(rec.Body.String(), "not enabled") {
		t.Fatalf("disabled: %d %s", rec.Code, rec.Body)
	}
	// Escaping: session ids / summaries cannot inject markup.
	h = Handler(fakeStore{sessions: []recording.SessionInfo{
		{SessionID: "<script>alert(1)</script>", Actor: "<b>x</b>"},
	}}, authToken)
	rec := do(h, "GET", basePath, "secret-token-123")
	if strings.Contains(rec.Body.String(), "<script>alert") {
		t.Fatalf("unescaped: %s", rec.Body)
	}
}
