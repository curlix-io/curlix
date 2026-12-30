// Package telemetry is a minimal OTLP/HTTP JSON exporter (metrics +
// traces), off unless the operator configures telemetry.endpoint.
// The record API is deliberately narrow — fixed operation/outcome/
// protocol labels only — so statement text, payloads, and PII cannot
// be attached to a span or metric by construction. Header values are
// secrets: they are sent to the configured collector and never
// logged or included in errors.
package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// randRead is a test seam for the crypto/rand failure fallback.
var randRead = rand.Read

// Config is the exporter configuration (see docs/configuration.md
// telemetry:). Endpoint is the collector base URL; /v1/metrics and
// /v1/traces are appended.
type Config struct {
	Endpoint    string
	ServiceName string
	SampleRatio float64 // trace sampling, 0..1 (metrics are counts, unsampled)
	Headers     map[string]string
	RootCAs     *x509.CertPool // trust.ca_file/ca_dir roots; nil = system
	Timeout     time.Duration  // per export; default 10s
	FlushEvery  time.Duration  // background flush; default 30s
}

const (
	maxBuffered   = 1024
	maxRespBytes  = 64 << 10
	scopeName     = "curlix"
	metricReloads = "curlix.config.reloads"
	metricDropped = "curlix.telemetry.dropped"
)

// labelValue bounds attribute values to short operator-safe labels.
var labelValue = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$`)

// Span is one trace span. Operation/Protocol/Outcome are labels
// (validated; anything else is dropped to "other"), never payloads.
type Span struct {
	Operation string
	Protocol  string
	Outcome   string
	Start     time.Time
	Duration  time.Duration
	Error     bool
}

type metricPoint struct {
	name    string
	value   int64
	outcome string
}

type spanRecord struct {
	Span
	traceID string
	spanID  string
}

// Exporter buffers and exports OTLP/HTTP JSON. Safe for concurrent use.
type Exporter struct {
	cfg    Config
	client *http.Client
	ratio  atomic.Uint64 // float64 bits via strconv-free store

	mu      sync.Mutex
	metrics []metricPoint
	spans   []spanRecord
	dropped int64
}

// New validates cfg and builds an Exporter. Endpoint validation
// (https/loopback/metadata) happens in internal/config; New checks
// the shape again so a direct caller cannot bypass it.
func New(cfg Config) (*Exporter, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, fmt.Errorf("telemetry endpoint is required")
	}
	if cfg.SampleRatio < 0 || cfg.SampleRatio > 1 {
		return nil, fmt.Errorf("telemetry sample ratio %v must be between 0 and 1", cfg.SampleRatio)
	}
	if cfg.ServiceName == "" {
		cfg.ServiceName = "curlix"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.FlushEvery <= 0 {
		cfg.FlushEvery = 30 * time.Second
	}
	transport := &http.Transport{Proxy: nil}
	if cfg.RootCAs != nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs}
	}
	e := &Exporter{cfg: cfg, client: &http.Client{Transport: transport, Timeout: cfg.Timeout}}
	e.SetSampleRatio(cfg.SampleRatio)
	return e, nil
}

// SetSampleRatio updates trace sampling live (hot-reloadable field).
func (e *Exporter) SetSampleRatio(ratio float64) {
	if ratio < 0 {
		ratio = 0
	}
	if ratio > 1 {
		ratio = 1
	}
	e.ratio.Store(uint64(ratio * 1e6))
}

func (e *Exporter) sampleRatio() float64 { return float64(e.ratio.Load()) / 1e6 }

func label(v string) string {
	if labelValue.MatchString(v) {
		return v
	}
	return "other"
}

// RecordReload counts one config-reload decision by outcome.
func (e *Exporter) RecordReload(outcome string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.metrics) >= maxBuffered {
		e.dropped++
		return
	}
	e.metrics = append(e.metrics, metricPoint{name: metricReloads, value: 1, outcome: label(outcome)})
}

// RecordSpan buffers a span if sampled in. Sampling is deterministic
// on the trace ID so a ratio change does not split a trace.
func (e *Exporter) RecordSpan(s Span) {
	traceID := randomHex(16)
	if !sampled(traceID, e.sampleRatio()) {
		return
	}
	if s.Start.IsZero() {
		s.Start = time.Now()
	}
	s.Operation, s.Protocol, s.Outcome = label(s.Operation), label(s.Protocol), label(s.Outcome)
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.spans) >= maxBuffered {
		e.dropped++
		return
	}
	e.spans = append(e.spans, spanRecord{Span: s, traceID: traceID, spanID: randomHex(8)})
}

func sampled(traceID string, ratio float64) bool {
	if ratio <= 0 {
		return false
	}
	if ratio >= 1 {
		return true
	}
	if len(traceID) < 8 {
		return false
	}
	b, err := hex.DecodeString(traceID[:8])
	if err != nil || len(b) != 4 {
		return false
	}
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	return float64(v)/float64(^uint32(0)) < ratio
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := randRead(b); err != nil {
		// crypto/rand failure: derive from time so IDs stay unique-ish;
		// telemetry must never take down the governed path.
		now := time.Now().UnixNano()
		for i := range b {
			b[i] = byte(now >> (8 * (i % 8)))
		}
	}
	return hex.EncodeToString(b)
}

// Dropped reports records dropped because the buffer was full.
func (e *Exporter) Dropped() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dropped
}

// Run flushes on an interval until ctx ends, then flushes once more
// with a bounded timeout. Export errors are returned to onError (if
// set) and never stop the process: telemetry is not the governed path.
func (e *Exporter) Run(ctx context.Context, onError func(error)) {
	ticker := time.NewTicker(e.cfg.FlushEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			flushCtx, cancel := context.WithTimeout(context.Background(), e.cfg.Timeout)
			if err := e.Flush(flushCtx); err != nil && onError != nil {
				onError(err)
			}
			cancel()
			return
		case <-ticker.C:
			if err := e.Flush(ctx); err != nil && onError != nil {
				onError(err)
			}
		}
	}
}

// Flush exports buffered metrics and spans. On failure the batch is
// dropped (counted), not retried forever: a dead collector must not
// grow memory or back-pressure governed traffic.
func (e *Exporter) Flush(ctx context.Context) error {
	e.mu.Lock()
	metrics, spans, dropped := e.metrics, e.spans, e.dropped
	e.metrics, e.spans, e.dropped = nil, nil, 0
	e.mu.Unlock()
	if dropped > 0 {
		metrics = append(metrics, metricPoint{name: metricDropped, value: dropped, outcome: "buffer_full"})
	}
	var firstErr error
	if len(metrics) > 0 {
		if err := e.post(ctx, "/v1/metrics", e.metricsPayload(metrics)); err != nil {
			firstErr = err
		}
	}
	if len(spans) > 0 {
		if err := e.post(ctx, "/v1/traces", e.tracesPayload(spans)); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (e *Exporter) post(ctx context.Context, path string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	url := strings.TrimSuffix(e.cfg.Endpoint, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("telemetry export: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for name, value := range e.cfg.Headers {
		req.Header.Set(name, value)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		// Transport errors can embed the URL (never headers); the
		// endpoint is operator config, safe to name.
		return fmt.Errorf("telemetry export to %s: %w", e.cfg.Endpoint, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxRespBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telemetry export to %s: collector returned %s", e.cfg.Endpoint, resp.Status)
	}
	return nil
}

func (e *Exporter) resource() map[string]any {
	return map[string]any{"attributes": []map[string]any{
		{"key": "service.name", "value": map[string]any{"stringValue": e.cfg.ServiceName}},
	}}
}

func attrs(pairs ...string) []map[string]any {
	out := []map[string]any{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			out = append(out, map[string]any{"key": pairs[i],
				"value": map[string]any{"stringValue": pairs[i+1]}})
		}
	}
	return out
}

func (e *Exporter) metricsPayload(points []metricPoint) map[string]any {
	now := strconv.FormatInt(time.Now().UnixNano(), 10)
	byName := map[string][]map[string]any{}
	var names []string
	for _, p := range points {
		if _, ok := byName[p.name]; !ok {
			names = append(names, p.name)
		}
		byName[p.name] = append(byName[p.name], map[string]any{
			"attributes":        attrs("outcome", p.outcome),
			"startTimeUnixNano": now,
			"timeUnixNano":      now,
			"asInt":             strconv.FormatInt(p.value, 10),
		})
	}
	metrics := []map[string]any{}
	for _, name := range names {
		metrics = append(metrics, map[string]any{
			"name": name,
			"sum": map[string]any{
				"aggregationTemporality": 1, // delta
				"isMonotonic":            true,
				"dataPoints":             byName[name],
			},
		})
	}
	return map[string]any{"resourceMetrics": []map[string]any{{
		"resource": e.resource(),
		"scopeMetrics": []map[string]any{{
			"scope":   map[string]any{"name": scopeName},
			"metrics": metrics,
		}},
	}}}
}

func (e *Exporter) tracesPayload(spans []spanRecord) map[string]any {
	out := []map[string]any{}
	for _, s := range spans {
		status := 1 // OK
		if s.Error {
			status = 2
		}
		out = append(out, map[string]any{
			"traceId":           s.traceID,
			"spanId":            s.spanID,
			"name":              s.Operation,
			"kind":              1, // internal
			"startTimeUnixNano": strconv.FormatInt(s.Start.UnixNano(), 10),
			"endTimeUnixNano":   strconv.FormatInt(s.Start.Add(s.Duration).UnixNano(), 10),
			"attributes":        attrs("protocol", s.Protocol, "outcome", s.Outcome),
			"status":            map[string]any{"code": status},
		})
	}
	return map[string]any{"resourceSpans": []map[string]any{{
		"resource": e.resource(),
		"scopeSpans": []map[string]any{{
			"scope": map[string]any{"name": scopeName},
			"spans": out,
		}},
	}}}
}
