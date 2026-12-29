// Package recordingui serves the minimal local web UI for session
// recordings: session list, redacted replay, and hash-chain
// verification. It renders only what recording.Store returns —
// events are redacted before storage, so the UI can never show a
// payload. Pages are self-contained (inline CSS, no external
// assets, no scripts) and every route requires the caller's
// existing approver identity: an Authorization bearer token, the
// approver-token header, or the HttpOnly cookie set by the token
// form on this same local listener.
package recordingui

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/curlix-io/curlix/internal/recording"
)

// Store is the recording read surface the UI needs.
type Store interface {
	List() ([]recording.SessionInfo, error)
	Replay(sessionID string) ([]recording.Event, error)
	Verify(sessionID string) error
}

// Authenticate reports whether the request carries a valid
// approver identity (token header or OIDC). The UI additionally
// accepts the cookie it sets after a token-form login, by
// presenting that cookie value back through Authenticate as a
// bearer token on a cloned request.
type Authenticate func(r *http.Request) bool

const (
	// CookieName holds the approver token after form login.
	CookieName = "curlix_recording_ui"
	basePath   = "/_curlix/recordings/ui"
)

// Handler returns the UI handler, mounted under
// /_curlix/recordings/ui. A nil store serves 404 recording_disabled
// (after auth, so the route does not leak configuration).
func Handler(store Store, auth Authenticate) http.Handler {
	h := &handler{store: store, auth: auth}
	return http.HandlerFunc(h.serve)
}

type handler struct {
	store Store
	auth  Authenticate
}

func (h *handler) authorized(r *http.Request) bool {
	if h.auth != nil && h.auth(r) {
		return true
	}
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" || h.auth == nil {
		return false
	}
	clone := r.Clone(r.Context())
	clone.Header = r.Header.Clone()
	clone.Header.Set("Authorization", "Bearer "+c.Value)
	return h.auth(clone)
}

func (h *handler) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodPost && r.URL.Path == basePath+"/login" {
		h.login(w, r)
		return
	}
	if !h.authorized(r) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = loginPage.Execute(w, map[string]any{"Error": ""})
		return
	}
	if h.store == nil {
		h.message(w, http.StatusNotFound, "Recording is not enabled on this agent.")
		return
	}
	switch {
	case r.URL.Path == basePath && r.Method == http.MethodGet:
		h.list(w)
	case strings.HasPrefix(r.URL.Path, basePath+"/") && r.Method == http.MethodGet:
		rest := strings.TrimPrefix(r.URL.Path, basePath+"/")
		if strings.HasSuffix(rest, "/verify") {
			h.verify(w, strings.TrimSuffix(rest, "/verify"))
			return
		}
		h.replay(w, rest)
	default:
		h.message(w, http.StatusNotFound, "Not found.")
	}
}

func (h *handler) login(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = loginPage.Execute(w, map[string]any{"Error": "Invalid form."})
		return
	}
	token := strings.TrimSpace(r.PostForm.Get("token"))
	clone := r.Clone(r.Context())
	clone.Header = r.Header.Clone()
	clone.Header.Set("Authorization", "Bearer "+token)
	if token == "" || h.auth == nil || !h.auth(clone) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = loginPage.Execute(w, map[string]any{"Error": "Invalid token."})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: token, Path: basePath,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, basePath, http.StatusSeeOther)
}

func (h *handler) list(w http.ResponseWriter) {
	sessions, err := h.store.List()
	if err != nil {
		h.message(w, http.StatusInternalServerError, "Recording store error: "+err.Error())
		return
	}
	type row struct {
		recording.SessionInfo
		Link string
	}
	rows := make([]row, 0, len(sessions))
	for _, s := range sessions {
		rows = append(rows, row{s, basePath + "/" + url.PathEscape(s.SessionID)})
	}
	_ = listPage.Execute(w, map[string]any{"Sessions": rows})
}

func (h *handler) replay(w http.ResponseWriter, session string) {
	events, err := h.store.Replay(session)
	if err != nil {
		h.message(w, http.StatusNotFound, "Session not found or chain invalid: "+err.Error())
		return
	}
	_ = replayPage.Execute(w, map[string]any{
		"Session": session, "Events": events,
		"VerifyLink": basePath + "/" + url.PathEscape(session) + "/verify",
	})
}

func (h *handler) verify(w http.ResponseWriter, session string) {
	if err := h.store.Verify(session); err != nil {
		h.message(w, http.StatusConflict, "Verification failed for "+session+": "+err.Error())
		return
	}
	h.message(w, http.StatusOK, "Hash chain verified for session "+session+".")
}

func (h *handler) message(w http.ResponseWriter, status int, text string) {
	w.WriteHeader(status)
	_ = messagePage.Execute(w, map[string]any{"Text": text, "Base": basePath})
}

const style = `<style>
body{font-family:system-ui,sans-serif;margin:2rem;color:#111;background:#fff}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:.4rem .6rem;text-align:left;font-size:.9rem}
th{background:#f4f4f4}a{color:#111}code{font-size:.85em}
</style>`

var (
	loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><title>Curlix recordings</title>` + style + `</head>
<body><h1>Curlix recordings</h1>
{{if .Error}}<p>{{.Error}}</p>{{end}}
<form method="post" action="/_curlix/recordings/ui/login">
<label>Approver token <input type="password" name="token" autocomplete="off"></label>
<button type="submit">Open recordings</button></form>
</body></html>`))
	listPage = template.Must(template.New("list").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><title>Curlix recordings</title>` + style + `</head>
<body><h1>Recorded sessions</h1>
<table><tr><th>Session</th><th>Actor</th><th>Resource</th><th>Events</th><th>Started</th><th>Ended</th></tr>
{{range .Sessions}}<tr><td><a href="{{.Link}}">{{.SessionID}}</a></td><td>{{.Actor}}</td>
<td>{{.Resource}}</td><td>{{.Events}}</td><td>{{.StartedAt}}</td><td>{{.EndedAt}}</td></tr>
{{else}}<tr><td colspan="6">No recorded sessions yet.</td></tr>{{end}}
</table></body></html>`))
	replayPage = template.Must(template.New("replay").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><title>Curlix recording</title>` + style + `</head>
<body><h1>Session {{.Session}}</h1>
<p>Redacted replay. <a href="{{.VerifyLink}}">Verify hash chain</a> ·
<a href="/_curlix/recordings/ui">All sessions</a></p>
<table><tr><th>#</th><th>Time</th><th>Actor</th><th>Resource</th><th>Action</th>
<th>Decision</th><th>Risk</th><th>Summary (redacted)</th><th>Hash</th></tr>
{{range .Events}}<tr><td>{{.Seq}}</td><td>{{.Time}}</td><td>{{.Actor}}</td><td>{{.Resource}}</td>
<td>{{.Action}}</td><td>{{.Decision}}</td><td>{{.RiskScore}}</td><td>{{.Summary}}</td>
<td><code>{{.Hash}}</code></td></tr>{{end}}
</table></body></html>`))
	messagePage = template.Must(template.New("message").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><title>Curlix recordings</title>` + style + `</head>
<body><p>{{.Text}}</p><p><a href="{{.Base}}">Recorded sessions</a></p></body></html>`))
)
