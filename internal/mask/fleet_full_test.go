package mask

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/fleet"
)

func applyCentral(t *testing.T, raw string) {
	t.Helper()
	fleet.ResetForTest()
	t.Cleanup(fleet.ResetForTest)
	var c fleet.CentralConfig
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	if err := fleet.ValidateCentral(c); err != nil {
		t.Fatal(err)
	}
	fleet.SetAppliedCentral(fleet.MergeTightenOnly(fleet.LocalFloor{}, c), c)
}

func rowOf(t *testing.T, m Masker, cols []Column, values ...string) []string {
	t.Helper()
	row := make([][]byte, len(values))
	for i, v := range values {
		row[i] = []byte(v)
	}
	out, err := m.MaskRow(context.Background(), cols, row)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, len(out))
	for i := range out {
		got[i] = string(out[i])
	}
	return got
}

func textCols(names ...string) []Column {
	cols := make([]Column, len(names))
	for i, n := range names {
		cols[i] = Column{Name: n, Text: true, FreeText: true}
	}
	return cols
}

func TestFleetFullLocalEnforcement(t *testing.T) {
	applyCentral(t, `{"version":3,"mask_mode":"strict",
	  "detection_rules":[
	    {"name":"cards","match_by":"detected_entities","strategy":"hash","supported_entity_types":["CREDIT_CARD"]},
	    {"name":"cols","match_by":"column_name","strategy":"mask","column_names":["secret_note"]},
	    {"name":"ids","match_by":"recognizer","strategy":"partial","recognizer_names":["employee-id"]}],
	  "recognizers":[{"name":"employee-id","supported_entity":"EMPLOYEE_ID","patterns":[{"regex":"EMP-\\d{6}"}],"deny_list":["BADGE-1"]}],
	  "entity_bundles":[{"name":"Financial","entity_types":["IBAN_CODE"]}],
	  "column_rules":{"pii":{"direct_pii_field_names":["email"]},"sql_pii":{"sql_pii_fields":["ssn"]}},
	  "field_rules":[{"driver":"postgres","database_name":"app","object_name":"payments","pii_fields":{"payment_token":"financial_fields"}}],
	  "resource_overrides":{"pg-main":{"mask_entities":["US_SSN"],"mask_mode":"strict"}},
	  "ner_enabled":true,"attribute_ids":["attr-1"]}`)
	l := NewLocal(LocalConfig{Entities: []string{"EMAIL_ADDRESS"}, ConnectionKey: "postgres__pg-main"})
	got := rowOf(t, l, textCols("note", "secret_note", "email", "payment_token", "ssn"),
		"card 4111 1111 1111 1111 id EMP-123456 badge BADGE-1 ssn 123-45-6789",
		"hello", "ada@example.com", "tok_live_123", "123-45-6789")
	if !strings.Contains(got[0], "sha256:") {
		t.Fatalf("central hash strategy not applied: %q", got[0])
	}
	if strings.Contains(got[0], "EMP-123456") || !strings.Contains(got[0], "3456") {
		t.Fatalf("recognizer partial strategy wrong: %q", got[0])
	}
	if strings.Contains(got[0], "BADGE-1") {
		t.Fatalf("recognizer deny_list not masked: %q", got[0])
	}
	if strings.Contains(got[0], "123-45-6789") {
		t.Fatalf("resource-override US_SSN not masked: %q", got[0])
	}
	if got[1] != "*****" {
		t.Fatalf("column_name mask strategy = %q", got[1])
	}
	if got[2] != "[REDACTED]" || got[3] != "[REDACTED]" || got[4] != "[REDACTED]" {
		t.Fatalf("mandatory columns = %q", got[2:])
	}
	// Bundle entity + NER enablement reach the detector.
	if got := localRow(t, l, "iban DE89370400440532013000"); !strings.Contains(got, "[REDACTED:IBAN_CODE]") {
		t.Fatalf("bundle IBAN not masked: %q", got)
	}
}

func TestFleetIgnoredAllowListOnlyCentralAdded(t *testing.T) {
	applyCentral(t, `{"version":1,"mask_entities":["US_SSN","CREDIT_CARD"],
	  "ignored_entities":["US_SSN","EMAIL_ADDRESS"],"allow_list":["4111 1111 1111 1111","ada@example.com"]}`)
	// EMAIL_ADDRESS is local floor: central ignore/allow must not suppress.
	// US_SSN/CREDIT_CARD are central-added: suppressed.
	l := NewLocal(LocalConfig{Entities: []string{"EMAIL_ADDRESS"}})
	got := localRow(t, l, "mail ada@example.com ssn 123-45-6789 card 4111 1111 1111 1111")
	if !strings.Contains(got, "[REDACTED:EMAIL_ADDRESS]") {
		t.Fatalf("local floor suppressed by central ignore/allow: %q", got)
	}
	if !strings.Contains(got, "123-45-6789") || !strings.Contains(got, "4111 1111 1111 1111") {
		t.Fatalf("central-added suppression failed: %q", got)
	}
}

func TestFleetGateMaskerTurnsOnWhenLocalOff(t *testing.T) {
	fleet.ResetForTest()
	defer fleet.ResetForTest()
	gate := NewFleetGateMasker(NewLocal(LocalConfig{NoDefaultEntities: true}))
	got := rowOf(t, gate, textCols("note"), "ssn 123-45-6789")
	if got[0] != "ssn 123-45-6789" {
		t.Fatalf("no central config must passthrough (local off): %q", got[0])
	}
	applyCentral(t, `{"version":1,"mask_mode":"strict","mask_entities":["US_SSN"]}`)
	got = rowOf(t, gate, textCols("note"), "ssn 123-45-6789 mail ada@example.com")
	if !strings.Contains(got[0], "[REDACTED:US_SSN]") {
		t.Fatalf("central strict did not turn masking on: %q", got[0])
	}
	if !strings.Contains(got[0], "ada@example.com") {
		t.Fatalf("central-only gate masked local default entity: %q", got[0])
	}
}

func TestFleetRemoteEnforcement(t *testing.T) {
	var analyzeBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if strings.HasSuffix(r.URL.Path, "/analyze") {
			analyzeBody = body
			// Return an EMAIL span and a central-added SSN span.
			texts := body["text"].([]any)
			text := texts[0].(string)
			span := func(entity, sub string) map[string]any {
				i := strings.Index(text, sub)
				return map[string]any{"entity_type": entity, "start": i, "end": i + len(sub), "score": 0.9}
			}
			_ = json.NewEncoder(w).Encode([][]map[string]any{{
				span("EMAIL_ADDRESS", "ada@example.com"),
				span("US_SSN", "123-45-6789"),
			}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"text": "remote-anonymized"})
	}))
	defer srv.Close()
	applyCentral(t, `{"version":1,"mask_mode":"strict","language":"fr",
	  "default_score_threshold":0.3,"ignored_entities":["US_SSN"],
	  "detection_rules":[{"name":"mail","match_by":"detected_entities","strategy":"hash","supported_entity_types":["EMAIL_ADDRESS"]}],
	  "recognizers":[{"name":"emp","supported_entity":"EMPLOYEE_ID","patterns":[{"regex":"EMP-\\d{6}"}]}],
	  "column_rules":{"pii":{"direct_pii_field_names":["payment_token"]}}}`)
	r := NewRemote(RemoteConfig{
		AnalyzeURL: srv.URL + "/analyze", AnonymizeURL: srv.URL + "/anonymize",
		Entities: []string{"EMAIL_ADDRESS"}, ScoreThreshold: 0.8,
	})
	got := rowOf(t, r, textCols("note", "payment_token"),
		"mail ada@example.com ssn 123-45-6789 id EMP-123456", "tok_live_123")
	if analyzeBody["language"] != "fr" {
		t.Fatalf("central language not sent: %v", analyzeBody["language"])
	}
	if analyzeBody["score_threshold"] != 0.3 {
		t.Fatalf("threshold not tightened to min: %v", analyzeBody["score_threshold"])
	}
	// Hash strategy applied locally (salt never remote): anonymize
	// endpoint result must not be used, SSN suppressed (central-added
	// + ignored), recognizer span masked.
	if !strings.Contains(got[0], "sha256:") || strings.Contains(got[0], "ada@example.com") {
		t.Fatalf("remote central hash not applied locally: %q", got[0])
	}
	if !strings.Contains(got[0], "123-45-6789") {
		t.Fatalf("central ignored SSN should pass: %q", got[0])
	}
	if strings.Contains(got[0], "EMP-123456") {
		t.Fatalf("remote recognizer span not masked: %q", got[0])
	}
	if got[1] != "[REDACTED]" {
		t.Fatalf("mandatory column = %q", got[1])
	}
}

func TestFleetRemoteStrictFailsClosedBestEffortLocal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	applyCentral(t, `{"version":1,"mask_mode":"strict","mask_entities":["EMAIL_ADDRESS"]}`)
	r := NewRemote(RemoteConfig{AnalyzeURL: srv.URL + "/analyze", AnonymizeURL: srv.URL + "/anonymize"})
	row := [][]byte{[]byte("mail ada@example.com")}
	if _, err := r.MaskRow(context.Background(), textCols("note"), row); err == nil {
		t.Fatal("central strict + analyze failure must fail closed")
	}
	// Central best-effort never loosens local strict.
	applyCentral(t, `{"version":2,"mask_mode":"best-effort","mask_entities":["EMAIL_ADDRESS"]}`)
	r2 := NewRemote(RemoteConfig{AnalyzeURL: srv.URL + "/analyze", AnonymizeURL: srv.URL + "/anonymize", Strict: true})
	if _, err := r2.MaskRow(context.Background(), textCols("note"), row); err == nil {
		t.Fatal("central best-effort loosened local strict")
	}
	// No analyze endpoint + central strict fails closed.
	applyCentral(t, `{"version":3,"mask_mode":"strict"}`)
	r3 := NewRemote(RemoteConfig{})
	if _, err := r3.MaskRow(context.Background(), textCols("note"), row); err == nil {
		t.Fatal("central strict with no endpoint must fail closed")
	}
}
