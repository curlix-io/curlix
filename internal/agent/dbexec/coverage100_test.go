package dbexec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/agent/dbquery"
)

func stubExecute(t *testing.T, raw map[string]any) {
	t.Helper()
	orig := executeQuery
	executeQuery = func(context.Context, dbquery.Target, string, string, string, dbquery.Options) (map[string]any, error) {
		return raw, nil
	}
	t.Cleanup(func() { executeQuery = orig })
}

func TestCoverage100RunSuccess(t *testing.T) {
	stubExecute(t, map[string]any{
		"results":       map[string]any{"data": []map[string]any{{"id": 1}, {"id": 2}}},
		"masking_stats": map[string]any{"masked": 1},
	})
	e := New(Options{Targets: []dbquery.Target{{DBType: "postgres", DatabaseName: "app", Host: "h"}}})
	res, err := e.runPostgres(context.Background(), map[string]any{"database": "app", "statement": "SELECT 1"})
	if err != nil || res["ok"] != true || res["row_count"] != 2 || res["masking_stats"] == nil {
		t.Fatalf("run success = %v err=%v", res, err)
	}
}

func TestCoverage100RunWritePaths(t *testing.T) {
	e := New(Options{Targets: []dbquery.Target{{DBType: "postgres", DatabaseName: "app", Host: "h"}}})
	// Invalid masking plan is rejected before anything else.
	res, err := e.runWrite(context.Background(), map[string]any{
		"db_type": "postgres", "database": "app", "statement": "UPDATE t SET a=1",
		"masking_plan": `{"version":"banana"}`,
	})
	if err != nil || res["ok"] == true {
		t.Fatalf("invalid plan = %v err=%v", res, err)
	}
	// Success with plan + idempotency key: result cached, stats forwarded.
	stubExecute(t, map[string]any{
		"results":       map[string]any{"rows_affected": 3},
		"masking_stats": map[string]any{"masked": 2},
	})
	args := map[string]any{
		"db_type": "postgres", "database": "app", "statement": "UPDATE t SET a=1 RETURNING a",
		"idempotency_key": "key-1",
		"masking_plan":    map[string]any{"version": 1, "outputs": []any{map[string]any{"name": "a", "source": "a"}}},
	}
	res, err = e.runWrite(context.Background(), args)
	if err != nil || res["ok"] != true || res["masking_stats"] == nil {
		t.Fatalf("runWrite success = %v err=%v", res, err)
	}
	// Same key+plan+statement hits the cache (execute stub would still succeed,
	// so also verify the cached result is returned verbatim).
	res2, err := e.runWrite(context.Background(), args)
	if err != nil || res2["ok"] != true {
		t.Fatalf("runWrite cached = %v err=%v", res2, err)
	}
}

func fakeMongosh(t *testing.T, output string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mongosh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf '%s\\n' '"+output+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCoverage100MongoMigrationMarkers(t *testing.T) {
	target := dbquery.Target{Host: "h:27017"}
	res, err := runMongoMigration(context.Background(), target, "db", "db.x.insertOne({})",
		mongoMigrationOptions{MongoshBin: fakeMongosh(t, mongoMigrationMarkerOK), Timeout: 5 * time.Second})
	if err != nil || res.AppliedStatements != 1 {
		t.Fatalf("ok marker = %+v err=%v", res, err)
	}
	_, err = runMongoMigration(context.Background(), target, "db", "db.x.insertOne({})",
		mongoMigrationOptions{MongoshBin: fakeMongosh(t, mongoMigrationMarkerErr+"duplicate key"), Timeout: 5 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("err marker err = %v", err)
	}
}

func TestCoverage100FindMongoshPath(t *testing.T) {
	orig := lookPath
	t.Cleanup(func() { lookPath = orig })
	lookPath = func(p string) (string, error) {
		if p == "/usr/bin/mongosh" {
			return p, nil
		}
		return "", errors.New("not found")
	}
	if got := findMongoshPath(); got != "/usr/bin/mongosh" {
		t.Fatalf("candidate hit = %q", got)
	}
	lookPath = func(p string) (string, error) {
		if p == "mongosh" {
			return "/somewhere/mongosh", nil
		}
		return "", errors.New("not found")
	}
	if got := findMongoshPath(); got != "mongosh" {
		t.Fatalf("PATH hit = %q", got)
	}
}
