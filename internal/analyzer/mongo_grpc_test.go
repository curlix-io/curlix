package analyzer

import "testing"

func TestAnalyzeMongoScores(t *testing.T) {
	cases := []struct {
		name  string
		shape MongoShape
		min   int
		max   int
		rule  string
	}{
		{"hello", MongoShape{Name: "hello"}, 0, 0, ""},
		{"ping", MongoShape{Name: "ping"}, 0, 0, ""},
		{"find filtered", MongoShape{Name: "find", Collection: "users"}, 5, 5, "read_command"},
		{"find unbounded", MongoShape{Name: "find", Unbounded: true}, 20, 20, "unbounded_read"},
		{"aggregate", MongoShape{Name: "aggregate"}, 10, 10, "aggregate_read"},
		{"aggregate out", MongoShape{Name: "aggregate", Operators: []string{"$match", "$out"}}, 60, 60, "pipeline_write"},
		{"aggregate merge dup", MongoShape{Name: "aggregate", Operators: []string{"$merge", "$merge"}}, 60, 60, "pipeline_write"},
		{"insert", MongoShape{Name: "insert", Documents: 3}, 25, 25, "insert_command"},
		{"insert large", MongoShape{Name: "insert", Documents: 500}, 40, 40, "large_batch"},
		{"update", MongoShape{Name: "update"}, 30, 30, "update_command"},
		{"update unbounded multi upsert", MongoShape{Name: "update", Unbounded: true, Multi: true, Upsert: true}, 85, 85, "unbounded_write"},
		{"delete filtered one", MongoShape{Name: "delete"}, 45, 45, "delete_command"},
		{"delete filtered multi", MongoShape{Name: "delete", Multi: true}, 60, 60, "multi_document_write"},
		{"delete unbounded multi", MongoShape{Name: "delete", Unbounded: true, Multi: true}, 90, 90, "unbounded_write"},
		{"findAndModify remove", MongoShape{Name: "findAndModify", Remove: true}, 45, 45, "delete_command"},
		{"findAndModify update", MongoShape{Name: "findAndModify", Upsert: true}, 45, 45, "update_command"},
		{"bulkWrite", MongoShape{Name: "bulkWrite", Documents: 2}, 40, 40, "bulk_write"},
		{"bulkWrite deletes", MongoShape{Name: "bulkWrite", BulkDeletes: 1, BulkUpdates: 1}, 65, 65, "bulk_delete"},
		{"drop", MongoShape{Name: "drop"}, 70, 70, "destructive_command"},
		{"dropDatabase", MongoShape{Name: "dropDatabase"}, 80, 80, "destructive_command"},
		{"shutdown", MongoShape{Name: "shutdown"}, 90, 90, "destructive_command"},
		{"createUser", MongoShape{Name: "createUser"}, 60, 60, "privilege_change"},
		{"createIndexes", MongoShape{Name: "createIndexes"}, 30, 30, "schema_change"},
		{"listCollections", MongoShape{Name: "listCollections"}, 5, 5, "read_command"},
		{"unknown", MongoShape{Name: "frobnicate"}, 35, 35, "unknown_command"},
		{"where js", MongoShape{Name: "find", Operators: []string{"$where"}}, 65, 65, "javascript_execution"},
		{"sensitive collection", MongoShape{Name: "find", Collection: "api_tokens"}, 30, 30, "sensitive_object"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := AnalyzeMongo(tc.shape)
			if r.Score < tc.min || r.Score > tc.max {
				t.Fatalf("score %d want %d..%d (%+v)", r.Score, tc.min, tc.max, r.Findings)
			}
			if tc.rule != "" {
				found := false
				for _, name := range r.Rules() {
					if name == tc.rule {
						found = true
					}
				}
				if !found {
					t.Fatalf("rules %v missing %s", r.Rules(), tc.rule)
				}
			}
		})
	}
}

func TestMongoWriteCommandClassification(t *testing.T) {
	reads := []string{"find", "aggregate", "count", "distinct", "listCollections", "hello", "ping", "getMore", "killCursors", "commitTransaction", "explain"}
	for _, name := range reads {
		if MongoWriteCommand(name) {
			t.Errorf("%s classified as write", name)
		}
	}
	writes := []string{"insert", "update", "delete", "bulkWrite", "drop", "dropDatabase", "createUser", "frobnicate", ""}
	for _, name := range writes {
		if !MongoWriteCommand(name) {
			t.Errorf("%s not classified as write", name)
		}
	}
}

func TestAnalyzeGRPCScores(t *testing.T) {
	cases := []struct {
		method string
		kind   GRPCMethodKind
		rule   string
		min    int
	}{
		{"/shop.Users/GetUser", GRPCRead, "sensitive_method", 20},
		{"/shop.Catalog/ListItems", GRPCRead, "", 0},
		{"/shop.Orders/CreateOrder", GRPCWrite, "write_method", 20},
		{"/shop.Orders/DeleteOrder", GRPCWrite, "delete_method", 45},
		{"/shop.Orders/FrobnicateOrder", GRPCUnknown, "unknown_method_verb", 25},
		{"/admin.Keys/RotateKey", GRPCWrite, "credential_method", 20},
		{"/shop.Reports/ExportUsers", GRPCRead, "bulk_export_method", 35},
		{"not-a-method", GRPCUnknown, "malformed_method", 50},
		{"/onlyservice", GRPCUnknown, "malformed_method", 50},
		{"/svc/", GRPCUnknown, "malformed_method", 50},
		{"", GRPCUnknown, "malformed_method", 50},
	}
	for _, tc := range cases {
		if got := ClassifyGRPCMethod(tc.method); got != tc.kind {
			t.Errorf("%s kind %s want %s", tc.method, got, tc.kind)
		}
		r := AnalyzeGRPC(tc.method)
		if r.Score < tc.min {
			t.Errorf("%s score %d want >= %d", tc.method, r.Score, tc.min)
		}
		if tc.rule != "" {
			found := false
			for _, name := range r.Rules() {
				if name == tc.rule {
					found = true
				}
			}
			if !found {
				t.Errorf("%s rules %v missing %s", tc.method, r.Rules(), tc.rule)
			}
		}
	}
	if svc, m := GRPCMethodName("/a.b.C/DoThing"); svc != "a.b.C" || m != "DoThing" {
		t.Fatalf("split = %q %q", svc, m)
	}
}

// Client startup metadata probes are reads: never held, never scored.
func TestAnalyzeMongoMetadataProbes(t *testing.T) {
	for _, name := range []string{"buildInfo", "getParameter", "atlasVersion"} {
		if MongoWriteCommand(name) {
			t.Fatalf("%s must not be a write command", name)
		}
		if got := AnalyzeMongo(MongoShape{Name: name}); got.Score != 0 {
			t.Fatalf("%s score = %d, want 0", name, got.Score)
		}
	}
}
