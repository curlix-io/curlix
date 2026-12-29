package sqlsampler

import (
	"context"
	"database/sql/driver"
	"testing"
)

// A result whose shape does not match the single scanned column (here two
// columns, as a changed catalog view would produce) fails the call instead
// of returning a partial result.
func TestScanShapeMismatchCoverage100(t *testing.T) {
	db, fd := registerFakeDB()
	defer db.Close()
	fd.setResult(`SELECT "email" FROM "users" WHERE "email" IS NOT NULL LIMIT 5`,
		[]string{"email", "extra"}, [][]driver.Value{{"value", "extra"}})
	fd.setResult("SELECT column_name FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2",
		[]string{"column_name", "extra"}, [][]driver.Value{{"value", "extra"}})
	fd.setResult("SELECT table_name FROM information_schema.tables WHERE table_schema = $1",
		[]string{"table_name", "extra"}, [][]driver.Value{{"value", "extra"}})

	s := New(db, "postgres")
	if samples, ok := s.Sample(context.Background(), "org:postgres:appdb:users", "email", 5); ok || samples != nil {
		t.Fatalf("Sample with mismatched result shape = %v, %v, want nil, false", samples, ok)
	}
	if cols, err := s.ListColumns(context.Background(), "public", "users"); err == nil || cols != nil {
		t.Fatalf("ListColumns with mismatched result shape = %v, %v, want nil, error", cols, err)
	}
	if tables, err := s.ListTables(context.Background(), "public"); err == nil || tables != nil {
		t.Fatalf("ListTables with mismatched result shape = %v, %v, want nil, error", tables, err)
	}
}
