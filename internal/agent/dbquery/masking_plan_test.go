package dbquery

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
)

func planResult(rows []map[string]any) map[string]any {
	return map[string]any{"status": "success", "results": map[string]any{"data": rows}}
}

func TestMaskingPlan_AliasOutputMaskedWholeCell(t *testing.T) {
	plan, err := ParseMaskingPlan(map[string]any{
		"version": 1, "strict": true,
		"outputs": []any{map[string]any{"name": "s", "source": "salary", "token": "[REDACTED:SALARY]"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	result := planResult([]map[string]any{
		{"s": "185000", "name": "Ada"},
		{"S": 192000, "name": "Grace"},
		{"s": nil, "name": "Edsger"},
	})
	stats := applyMaskingPlan(plan, result)
	rows := result["results"].(map[string]any)["data"].([]map[string]any)
	if rows[0]["s"] != "[REDACTED:SALARY]" || rows[1]["S"] != "[REDACTED:SALARY]" {
		t.Fatalf("alias not masked whole-cell: %v", rows)
	}
	if rows[0]["name"] != "Ada" || rows[2]["s"] != nil {
		t.Fatalf("control/null cell changed: %v", rows)
	}
	if !stats.PlanApplied || stats.OutputsMasked != 1 || stats.CellsMasked != 2 || stats.UnknownLineage {
		t.Fatalf("bad stats: %+v", stats)
	}
	raw, _ := json.Marshal(stats.asMap())
	if strings.Contains(string(raw), "185000") || strings.Contains(string(raw), "Ada") {
		t.Fatalf("stats leak raw values: %s", raw)
	}
}

func TestMaskingPlan_TransformOutputsMaskedWhole(t *testing.T) {
	plan, err := ParseMaskingPlan(`{"version":"masking_plan_v1","strict":true,"outputs":[
		{"name":"ssn_tail","source":"ssn","transform":"substr"},
		{"name":"email_b64","source":"email","transform":"base64"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	result := planResult([]map[string]any{{"ssn_tail": "6789", "email_b64": "YWRhQGV4YW1wbGUuY29t", "id": "7"}})
	stats := applyMaskingPlan(plan, result)
	row := result["results"].(map[string]any)["data"].([]map[string]any)[0]
	if row["ssn_tail"] != "[REDACTED]" || row["email_b64"] != "[REDACTED]" || row["id"] != "7" {
		t.Fatalf("transform output not masked whole: %v", row)
	}
	if stats.OutputsMasked != 2 || stats.CellsMasked != 2 {
		t.Fatalf("bad stats: %+v", stats)
	}
}

func TestMaskingPlan_MongoRenameAndPath(t *testing.T) {
	plan := &MaskingPlan{
		Version: 1, Strict: true,
		Outputs: []MaskingOutput{{Name: "pay", Source: "salary"}},
		Paths:   []MaskingPath{{Path: "profile.contact.email", Source: "email", Token: "[REDACTED:EMAIL]"}},
	}
	result := planResult([]map[string]any{{
		"pay":     185000,
		"profile": map[string]any{"contact": map[string]any{"email": "ada@example.com", "city": "Springfield"}},
		"tags":    []any{map[string]any{"pay": 1}, map[string]any{"label": "ok"}},
	}})
	stats := applyMaskingPlan(plan, result)
	doc := result["results"].(map[string]any)["data"].([]map[string]any)[0]
	contact := doc["profile"].(map[string]any)["contact"].(map[string]any)
	if doc["pay"] != "[REDACTED]" || contact["email"] != "[REDACTED:EMAIL]" || contact["city"] != "Springfield" {
		t.Fatalf("mongo rename/path not masked: %v", doc)
	}
	if doc["tags"].([]any)[0].(map[string]any)["pay"] != "[REDACTED]" {
		t.Fatalf("nested renamed field not masked: %v", doc["tags"])
	}
	if stats.OutputsMasked != 2 || stats.CellsMasked != 3 {
		t.Fatalf("bad stats: %+v", stats)
	}
}

func TestMaskingPlan_NestedJSONStringCell(t *testing.T) {
	plan := &MaskingPlan{Version: 1, Outputs: []MaskingOutput{{Name: "salary"}}}
	result := planResult([]map[string]any{
		{"payload": `{"salary":185000,"team":"eng"}`, "note": `{"team":"eng"}`},
	})
	stats := applyMaskingPlan(plan, result)
	row := result["results"].(map[string]any)["data"].([]map[string]any)[0]
	if strings.Contains(row["payload"].(string), "185000") || !strings.Contains(row["payload"].(string), "[REDACTED]") {
		t.Fatalf("nested JSON cell leaked: %v", row["payload"])
	}
	if row["note"] != `{"team":"eng"}` {
		t.Fatalf("untouched JSON cell re-encoded: %v", row["note"])
	}
	if stats.CellsMasked != 1 {
		t.Fatalf("bad stats: %+v", stats)
	}
}

func TestMaskingPlan_StrictFailsClosedBeforeExecute(t *testing.T) {
	target := Target{Host: "127.0.0.1:1", User: "u", Password: "p", SSLMode: "disable"}
	live := mask.NewChain(mask.NewLocal(mask.LocalConfig{}))
	cases := []struct {
		name string
		opts Options
	}{
		{"unknown lineage over classified sources", Options{Masker: live, ApplyPII: true, MaskingPlan: &MaskingPlan{
			Version: 1, Strict: true, UnknownLineage: true, ClassifiedSources: []string{"salary"}}}},
		{"noop masker", Options{Masker: mask.Noop{}, ApplyPII: true, MaskingPlan: &MaskingPlan{Version: 1, Strict: true}}},
		{"nil masker", Options{ApplyPII: true, MaskingPlan: &MaskingPlan{Version: 1, Strict: true}}},
		{"empty chain (mask off)", Options{Masker: mask.NewChain(), ApplyPII: true, MaskingPlan: &MaskingPlan{Version: 1, Strict: true}}},
		{"apply pii off with plan", Options{Masker: live, ApplyPII: false, MaskingPlan: &MaskingPlan{Version: 1}}},
		{"unsupported version", Options{Masker: live, ApplyPII: true, MaskingPlan: &MaskingPlan{Version: 2, Strict: true}}},
	}
	for _, tc := range cases {
		_, err := Execute(context.Background(), target, "postgres", "db", "SELECT salary AS s FROM t", tc.opts)
		if err == nil || !strings.Contains(err.Error(), "masking_plan") {
			t.Fatalf("%s: expected masking_plan fail-closed error, got %v", tc.name, err)
		}
	}
}

func TestParseMaskingPlan_AbsentAndInvalid(t *testing.T) {
	for _, v := range []any{nil, "", "  "} {
		plan, err := ParseMaskingPlan(v)
		if plan != nil || err != nil {
			t.Fatalf("absent plan %q: got %v, %v", v, plan, err)
		}
	}
	if _, err := ParseMaskingPlan(`{"version":"banana"}`); err == nil {
		t.Fatal("invalid version accepted")
	}
	plan, err := ParseMaskingPlan(`{"version":"v1","classified_sources":"salary","unknown_lineage":true}`)
	if err != nil || len(plan.ClassifiedSources) != 1 || plan.ClassifiedSources[0] != "salary" {
		t.Fatalf("single classified source not normalised: %+v, %v", plan, err)
	}
}

func TestMaskingPlan_UnknownContainerAndFreeText(t *testing.T) {
	plan, err := ParseMaskingPlan(`{"version":1,"strict":true,
		"unknown_paths":["profile","xs","j","notes"],
		"entity_tokens":["[name]","[salary]","[date]","[iban]","[address]"]}`)
	if err != nil {
		t.Fatal(err)
	}
	result := planResult([]map[string]any{{
		"profile": map[string]any{"x": "Ava Chen", "nested": map[string]any{"y": 185000}},
		"xs":      []any{"Ava Chen", 185000},
		"j":       `{"k":"Ava Chen"}`,
		"notes":   "note: Ava Chen 185000 1990-04-12 DE89370400440532013000 12 Elm Street, Springfield end",
		"city":    "Springfield",
	}})
	stats := applyMaskingPlan(plan, result)
	rows := result["results"].(map[string]any)["data"].([]map[string]any)
	raw, _ := json.Marshal(rows)
	for _, leak := range []string{"Ava Chen", "185000", "1990-04-12", "DE89370400440532013000", "Elm Street"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("unknown leak %q in %s", leak, raw)
		}
	}
	if rows[0]["city"] != "Springfield" {
		t.Fatalf("control changed: %v", rows[0])
	}
	notes, _ := rows[0]["notes"].(string)
	for _, token := range []string{"[name]", "[salary]", "[date]", "[iban]", "[address]"} {
		if !strings.Contains(notes, token) {
			t.Fatalf("notes missing %s: %q", token, notes)
		}
	}
	if !stats.PlanApplied || stats.CellsMasked == 0 {
		t.Fatalf("bad stats: %+v", stats)
	}
}

func TestMaskingPlan_UnknownScalarControlsAndTabular(t *testing.T) {
	plan, err := ParseMaskingPlan(`{"version":1,"strict":true,
		"unknown_outputs":["city","order_total","notes"],
		"entity_tokens":["[name]"]}`)
	if err != nil {
		t.Fatal(err)
	}
	result := map[string]any{"results": map[string]any{"data": map[string]any{
		"columns": []any{"city", "order_total", "notes"},
		"rows":    []any{[]any{"Springfield", 185000, "Ava Chen"}},
	}}}
	applyMaskingPlan(plan, result)
	data := result["results"].(map[string]any)["data"].(map[string]any)
	row := data["rows"].([]any)[0].([]any)
	if row[0] != "Springfield" || row[1] != 185000 || row[2] != "[name]" {
		t.Fatalf("tabular unknown handling wrong: %v", row)
	}
}
