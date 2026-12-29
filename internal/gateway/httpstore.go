package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// HTTPStore reports native-session lifecycle to an external control plane over HTTP. The control
// plane remains the single writer of the shared session store. Pure net/http so the module stays
// offline-buildable. The base path is configurable so the gateway is not tied to any one backend.
//
// Contract (basePath defaults to DefaultSessionPath, /api/v1/sessions/native):
//
//	POST {baseURL}{basePath}
//	     body  SessionRecord (json) -> 201 {"id": "<session id>"}
//	POST {baseURL}{basePath}/{id}/close
//	     body  SessionResult (json) -> 200
//	POST {baseURL}{basePath}/{id}/transcript
//	     body  TranscriptChunks (json) -> 200
//	POST {baseURL}{basePath}/{id}/replay/events
//	     body  ReplayEvent (json, organization_id in body) -> 201
//	     Service-authenticated replay ingest (same bearer as lifecycle);
//	     the user-facing ingest is POST /api/v1/sessions/{id}/replay/events.
//
// Authorization: Bearer <token> on both calls.
type HTTPStore struct {
	baseURL  string
	basePath string
	token    string
	client   *http.Client
}

// DefaultSessionPath is used when NewHTTPStore is given an empty basePath.
const DefaultSessionPath = "/api/v1/sessions/native"

// NewHTTPStore builds a reporter. baseURL is the control-plane origin; basePath is the session
// lifecycle route (empty uses DefaultSessionPath).
func NewHTTPStore(baseURL, basePath, token string) *HTTPStore {
	bp := strings.TrimRight(strings.TrimSpace(basePath), "/")
	if bp == "" {
		bp = DefaultSessionPath
	}
	return &HTTPStore{
		baseURL:  strings.TrimRight(baseURL, "/"),
		basePath: bp,
		token:    token,
		client:   &http.Client{Timeout: 10 * time.Second},
	}
}

// SessionStarted implements Store.
func (h *HTTPStore) SessionStarted(ctx context.Context, rec SessionRecord) (string, error) {
	var out struct {
		ID string `json:"id"`
	}
	if err := h.post(ctx, h.basePath, rec, &out); err != nil {
		return "", err
	}
	return out.ID, nil
}

// SessionEnded implements Store.
func (h *HTTPStore) SessionEnded(ctx context.Context, sessionID string, res SessionResult) error {
	if strings.TrimSpace(sessionID) == "" {
		return nil
	}
	return h.post(ctx, h.basePath+"/"+url.PathEscape(sessionID)+"/close", res, nil)
}

// SessionTranscript implements Store.
func (h *HTTPStore) SessionTranscript(ctx context.Context, sessionID string, chunks TranscriptChunks) error {
	if strings.TrimSpace(sessionID) == "" {
		return nil
	}
	return h.post(ctx, h.basePath+"/"+url.PathEscape(sessionID)+"/transcript", chunks, nil)
}

// ReplayEvent implements ReplayStore: one content-free event to the
// service-authenticated replay ingest under the native-session path.
func (h *HTTPStore) ReplayEvent(ctx context.Context, sessionID string, ev ReplayEvent) error {
	if strings.TrimSpace(sessionID) == "" {
		return nil
	}
	return h.post(ctx, h.basePath+"/"+url.PathEscape(sessionID)+"/replay/events", ev, nil)
}

func (h *HTTPStore) post(ctx context.Context, path string, body any, out any) error {
	payload, err := marshalJSON(body)
	if err != nil {
		return err
	}
	req, err := newHTTPRequest(ctx, http.MethodPost, h.baseURL+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if h.token != "" {
		req.Header.Set("Authorization", "Bearer "+h.token)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("control plane %s -> %d: %s", path, resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	if out != nil {
		// Bounded: the only decoded response is a session id; a
		// misbehaving control plane must not stream unbounded JSON
		// into gateway memory. Oversized bodies fail closed.
		return json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(out)
	}
	return nil
}
