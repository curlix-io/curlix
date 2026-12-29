package dbquery

import (
	"bufio"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/curlix-io/curlix/internal/mask"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// --- fake database/sql driver ---

type covDriver struct {
	cols     []string
	rows     [][]driver.Value
	queryErr error
	nextErr  error // returned by Next after rows are exhausted (instead of EOF)
}

type covAgent struct{ d *covDriver }

func (c covAgent) Connect(context.Context) (driver.Conn, error) { return &covConn{d: c.d}, nil }
func (c covAgent) Driver() driver.Driver                        { return covDriverImpl{d: c.d} }

type covDriverImpl struct{ d *covDriver }

func (i covDriverImpl) Open(string) (driver.Conn, error) { return &covConn{d: i.d}, nil }

type covConn struct{ d *covDriver }

func (c *covConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("no prepare") }
func (c *covConn) Close() error                        { return nil }
func (c *covConn) Begin() (driver.Tx, error)           { return covTx{}, nil }
func (c *covConn) QueryContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	if c.d.queryErr != nil {
		return nil, c.d.queryErr
	}
	return &covRows{d: c.d}, nil
}
func (c *covConn) ExecContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}

type covTx struct{}

func (covTx) Commit() error   { return nil }
func (covTx) Rollback() error { return nil }

type covRows struct {
	d   *covDriver
	idx int
}

func (r *covRows) Columns() []string { return r.d.cols }
func (r *covRows) Close() error      { return nil }
func (r *covRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.d.rows) {
		if r.d.nextErr != nil {
			return r.d.nextErr
		}
		return io.EOF
	}
	copy(dest, r.d.rows[r.idx])
	r.idx++
	return nil
}

// stubSQLOpen routes sqlOpen to a fake driver and captures driver name + DSN.
func stubSQLOpen(t *testing.T, d *covDriver) (captured *[]string) {
	t.Helper()
	orig := sqlOpen
	var got []string
	sqlOpen = func(driverName, dsn string) (*sql.DB, error) {
		got = append(got, driverName+" "+dsn)
		return sql.OpenDB(covAgent{d: d}), nil
	}
	t.Cleanup(func() { sqlOpen = orig })
	return &got
}

func stubSQLOpenErr(t *testing.T) {
	t.Helper()
	orig := sqlOpen
	sqlOpen = func(string, string) (*sql.DB, error) { return nil, errors.New("open boom") }
	t.Cleanup(func() { sqlOpen = orig })
}

type covErrMasker struct{}

func (covErrMasker) MaskRow(context.Context, []mask.Column, [][]byte) ([][]byte, error) {
	return nil, errors.New("mask boom")
}

func TestCoverage100SQLQueryPaths(t *testing.T) {
	ctx := context.Background()
	target := Target{Host: "db.internal:5432", User: "u", Password: "p", DatabaseName: "appdb"}
	good := &covDriver{cols: []string{"id", "note"}, rows: [][]driver.Value{{int64(1), "hello"}}}

	// Postgres success; sslmode defaults to require in the DSN.
	captured := stubSQLOpen(t, good)
	res, err := executePostgres(ctx, target, "appdb", "SELECT 1", Options{MaxRows: 10}, mask.Noop{})
	if err != nil || res["status"] != "success" {
		t.Fatalf("postgres = %v err=%v", res, err)
	}
	if len(*captured) != 1 || !strings.Contains((*captured)[0], "sslmode=require") {
		t.Fatalf("postgres DSN = %v", *captured)
	}
	// MySQL success with database fallback to target.DatabaseName.
	if _, err := executeMySQL(ctx, target, "", "SELECT 1", Options{MaxRows: 10}, mask.Noop{}); err != nil {
		t.Fatalf("mysql = %v", err)
	}
	// Snowflake success with database fallback.
	sfTarget := Target{Host: "xy12345.us-east-1", User: "u", Password: "p", DatabaseName: "appdb"}
	if _, err := executeSnowflake(ctx, sfTarget, "", "SELECT 1", Options{MaxRows: 10}, mask.Noop{}); err != nil {
		t.Fatalf("snowflake = %v", err)
	}
	// Masker error propagates on all three engines.
	for name, fn := range map[string]func() error{
		"postgres": func() error {
			_, e := executePostgres(ctx, target, "appdb", "SELECT 1", Options{MaxRows: 10}, covErrMasker{})
			return e
		},
		"mysql": func() error {
			_, e := executeMySQL(ctx, target, "appdb", "SELECT 1", Options{MaxRows: 10}, covErrMasker{})
			return e
		},
		"snowflake": func() error {
			_, e := executeSnowflake(ctx, sfTarget, "appdb", "SELECT 1", Options{MaxRows: 10}, covErrMasker{})
			return e
		},
	} {
		if err := fn(); err == nil || !strings.Contains(err.Error(), "mask boom") {
			t.Fatalf("%s mask err = %v", name, err)
		}
	}
}

func TestCoverage100SQLQueryErrors(t *testing.T) {
	ctx := context.Background()
	target := Target{Host: "db.internal:5432", User: "u", Password: "p", DatabaseName: "appdb"}
	sfTarget := Target{Host: "xy12345", User: "u", Password: "p", DatabaseName: "appdb"}
	engines := map[string]func() error{
		"postgres": func() error {
			_, e := executePostgres(ctx, target, "appdb", "SELECT 1", Options{MaxRows: 10}, mask.Noop{})
			return e
		},
		"mysql": func() error {
			_, e := executeMySQL(ctx, target, "appdb", "SELECT 1", Options{MaxRows: 10}, mask.Noop{})
			return e
		},
		"snowflake": func() error {
			_, e := executeSnowflake(ctx, sfTarget, "appdb", "SELECT 1", Options{MaxRows: 10}, mask.Noop{})
			return e
		},
	}

	// Query error.
	stubSQLOpen(t, &covDriver{queryErr: errors.New("query boom")})
	for name, fn := range engines {
		if err := fn(); err == nil || !strings.Contains(err.Error(), "query boom") {
			t.Fatalf("%s query err = %v", name, err)
		}
	}
	// Columns error (seam).
	origCols := rowsColumns
	rowsColumns = func(*sql.Rows) ([]string, error) { return nil, errors.New("cols boom") }
	stubSQLOpen(t, &covDriver{cols: []string{"id"}, rows: [][]driver.Value{{int64(1)}}})
	for name, fn := range engines {
		if err := fn(); err == nil || !strings.Contains(err.Error(), "cols boom") {
			t.Fatalf("%s cols err = %v", name, err)
		}
	}
	rowsColumns = origCols
	// Scan error (seam).
	origScan := rowsScan
	rowsScan = func(*sql.Rows, ...any) error { return errors.New("scan boom") }
	stubSQLOpen(t, &covDriver{cols: []string{"id"}, rows: [][]driver.Value{{int64(1)}}})
	for name, fn := range engines {
		if err := fn(); err == nil || !strings.Contains(err.Error(), "scan boom") {
			t.Fatalf("%s scan err = %v", name, err)
		}
	}
	rowsScan = origScan
	// Rows iteration error after one good row.
	stubSQLOpen(t, &covDriver{
		cols:    []string{"id"},
		rows:    [][]driver.Value{{int64(1)}},
		nextErr: errors.New("next boom"),
	})
	for name, fn := range engines {
		if err := fn(); err == nil || !strings.Contains(err.Error(), "next boom") {
			t.Fatalf("%s rows err = %v", name, err)
		}
	}
	// Open error.
	stubSQLOpenErr(t)
	for name, fn := range engines {
		if err := fn(); err == nil || !strings.Contains(err.Error(), "open boom") {
			t.Fatalf("%s open err = %v", name, err)
		}
	}
	// Write path: open error, database fallback, unsupported driver.
	if _, err := executeWriteSQL(ctx, target, "postgres", "", "UPDATE t SET a=1", Options{}); err == nil {
		t.Fatal("write open err = nil")
	}
	if _, err := executeWriteSQL(ctx, target, "oracle", "appdb", "UPDATE t SET a=1", Options{}); err == nil {
		t.Fatal("unsupported write driver must error")
	}
}

func TestCoverage100MetadataPaths(t *testing.T) {
	ctx := context.Background()
	// Postgres metadata: sslmode default + query error, then scan error, then open error.
	pgTarget := Target{Host: "db.internal:5432", User: "u", Password: "p"}
	captured := stubSQLOpen(t, &covDriver{queryErr: errors.New("query boom")})
	if _, err := discoverPostgresMetadata(ctx, pgTarget, "appdb"); err == nil {
		t.Fatal("pg metadata query err = nil")
	}
	if len(*captured) != 1 || !strings.Contains((*captured)[0], "sslmode=require") {
		t.Fatalf("pg metadata DSN = %v", *captured)
	}
	stubSQLOpen(t, &covDriver{cols: []string{"only"}, rows: [][]driver.Value{{"x"}}})
	if _, err := discoverPostgresMetadata(ctx, pgTarget, "appdb"); err == nil {
		t.Fatal("pg metadata scan err = nil")
	}
	// MySQL metadata: default port appended, query error, scan error.
	myTarget := Target{Host: "db.internal", User: "u", Password: "p"}
	captured = stubSQLOpen(t, &covDriver{queryErr: errors.New("query boom")})
	if _, err := discoverMysqlMetadata(ctx, myTarget, "appdb"); err == nil {
		t.Fatal("mysql metadata query err = nil")
	}
	if len(*captured) != 1 || !strings.Contains((*captured)[0], "db.internal:3306") {
		t.Fatalf("mysql metadata DSN = %v", *captured)
	}
	stubSQLOpen(t, &covDriver{cols: []string{"only"}, rows: [][]driver.Value{{"x"}}})
	if _, err := discoverMysqlMetadata(ctx, myTarget, "appdb"); err == nil {
		t.Fatal("mysql metadata scan err = nil")
	}
	stubSQLOpenErr(t)
	if _, err := discoverPostgresMetadata(ctx, pgTarget, "appdb"); err == nil {
		t.Fatal("pg metadata open err = nil")
	}
	if _, err := discoverMysqlMetadata(ctx, myTarget, "appdb"); err == nil {
		t.Fatal("mysql metadata open err = nil")
	}
}

func stubMongoConnectErr(t *testing.T) *[]string {
	t.Helper()
	orig := mongoConnect
	var uris []string
	mongoConnect = func(_ context.Context, opts ...*options.ClientOptions) (*mongo.Client, error) {
		if len(opts) > 0 {
			uris = append(uris, opts[0].GetURI())
		}
		return nil, errors.New("connect boom")
	}
	t.Cleanup(func() { mongoConnect = orig })
	return &uris
}

func TestCoverage100MongoConnectErrorsAndMetadataURI(t *testing.T) {
	ctx := context.Background()
	uris := stubMongoConnectErr(t)
	// Metadata: host without port gets :27017, credentials embedded in URI.
	target := Target{Host: "mongo.internal", User: "u", Password: "p"}
	if _, err := discoverMongoMetadata(ctx, target, "appdb"); err == nil {
		t.Fatal("mongo metadata connect err = nil")
	}
	if len(*uris) != 1 || !strings.Contains((*uris)[0], "u:p@mongo.internal:27017") {
		t.Fatalf("mongo metadata URI = %v", *uris)
	}
	if _, err := executeMongo(ctx, Target{Host: "mongo.internal:27017"}, "appdb", "db.users.find({})", Options{MaxRows: 10}, mask.Noop{}); err == nil {
		t.Fatal("executeMongo connect err = nil")
	}
	if _, err := executeWriteMongo(ctx, Target{Host: "mongo.internal:27017"}, "appdb", `db.users.insertOne({"a":1})`, Options{}); err == nil {
		t.Fatal("executeWriteMongo connect err = nil")
	}
}

func TestCoverage100MongoMetadataListError(t *testing.T) {
	// Fake server with no listCollections answer: default ok=1 reply has no
	// cursor, so ListCollectionNames errors.
	addr := fakeMongoServer(t, fakeMongoServerOpts{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := discoverMongoMetadata(ctx, Target{Host: addr}, "appdb"); err == nil {
		t.Fatal("list collections err = nil")
	}
}

func TestCoverage100MongoParseAndPingAndLimit(t *testing.T) {
	for stmt, wantLimit := range map[string]int64{
		"db.users.find({}).limit(3)":                      3,
		"db.orders.aggregate([{\"$match\":{}}]).limit(2)": 2,
	} {
		parsed, err := parseMongoStatement(stmt)
		if err != nil || parsed.limit != wantLimit {
			t.Fatalf("parse %q = %+v err=%v", stmt, parsed, err)
		}
	}
	// DSN verbatim with database fallback.
	uri, dbName, err := mongoURI(Target{DSN: "mongodb://h:27017", DatabaseName: "fallback"}, "", Options{})
	if err != nil || uri != "mongodb://h:27017" || dbName != "fallback" {
		t.Fatalf("mongoURI = %q %q err=%v", uri, dbName, err)
	}
	addr := fakeMongoServer(t, fakeMongoServerOpts{findNote: "hello"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Ping succeeds against the fake server's default ok reply.
	res, err := Execute(ctx, Target{Host: addr}, "mongo", "db", "ping", Options{})
	if err != nil || res["status"] != "success" {
		t.Fatalf("ping = %v err=%v", res, err)
	}
	// Statement limit below MaxRows clamps the find limit.
	res, err = Execute(ctx, Target{Host: addr}, "mongo", "db", "db.users.find({}).limit(1)", Options{MaxRows: 100})
	if err != nil || res["status"] != "success" {
		t.Fatalf("limited find = %v err=%v", res, err)
	}
	// Masker error propagates from maskDocuments.
	if _, err := Execute(ctx, Target{Host: addr}, "mongo", "db", "db.users.find({})",
		Options{Masker: covErrMasker{}, ApplyPII: true}); err == nil {
		t.Fatal("maskDocuments err = nil")
	}
	// Masking plan applied by Execute, stats attached.
	plan := &MaskingPlan{Version: 1, Outputs: []MaskingOutput{{Name: "note", Source: "note"}}}
	res, err = Execute(ctx, Target{Host: addr}, "mongo", "db", "db.users.find({})",
		Options{ApplyPII: true, MaskingPlan: plan})
	if err != nil {
		t.Fatalf("plan execute err = %v", err)
	}
	stats, ok := res["masking_stats"].(map[string]any)
	if !ok || stats["cells_masked"] != 1 {
		t.Fatalf("masking_stats = %v", res["masking_stats"])
	}
}

// covMongoServer serves find replies with a live cursor id, then fails getMore,
// and (when badDoc) returns a firstBatch document that fails to decode.
func covMongoServer(t *testing.T, badDoc bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				for {
					reqID, opcode, body, ok := fmReadMsg(br)
					if !ok {
						return
					}
					if opcode == 2004 {
						_, _ = conn.Write(fmOpReply(fmHelloReply(), reqID))
						continue
					}
					switch {
					case fmContains(body, "getMore"):
						_, _ = conn.Write(fmOpMsgReply(fmBdoc(
							fmEdouble("ok", 0), fmEstring("errmsg", "getMore boom"), fmEint32("code", 12345),
						), reqID))
					case fmContains(body, "find") || fmContains(body, "aggregate"):
						var doc []byte
						if badDoc {
							// Element with an invalid BSON type byte.
							doc = fmBdoc([]byte{0xff, 'x', 0x00, 0x01})
						} else {
							doc = fmBdoc(fmEstring("note", "hello"))
						}
						batch := fmBdoc(fmEnested(0x03, "0", doc))
						cursor := fmBdoc(fmEnested(0x04, "firstBatch", batch), fmEstring("ns", "db.users"), fmEint64("id", 4242))
						_, _ = conn.Write(fmOpMsgReply(fmBdoc(fmEnested(0x03, "cursor", cursor), fmEdouble("ok", 1)), reqID))
					default:
						_, _ = conn.Write(fmOpMsgReply(fmBdoc(fmEdouble("ok", 1)), reqID))
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestCoverage100MongoCursorErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// getMore failure surfaces as cursor.Err after the first batch.
	addr := covMongoServer(t, false)
	if _, err := Execute(ctx, Target{Host: addr}, "mongo", "db", "db.users.find({})", Options{MaxRows: 100}); err == nil {
		t.Fatal("cursor err = nil")
	}
	// Undecodable document surfaces as a decode error.
	addr = covMongoServer(t, true)
	if _, err := Execute(ctx, Target{Host: addr}, "mongo", "db", "db.users.find({})", Options{MaxRows: 100}); err == nil {
		t.Fatal("decode err = nil")
	}
}

func TestCoverage100WriteMongoAggregateDrain(t *testing.T) {
	addr := fakeMongoServer(t, fakeMongoServerOpts{aggNote: "agg-result"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := Execute(ctx, Target{Host: addr}, "mongo", "db",
		`db.users.aggregate([{"$match":{"a":1}}])`, Options{Write: true})
	if err != nil || res["status"] != "success" {
		t.Fatalf("write aggregate = %v err=%v", res, err)
	}
}

func TestCoverage100MaskingPlanCases(t *testing.T) {
	// Version forms: empty and null decode to 0.
	for _, raw := range []string{`{"version":""}`, `{"version":null}`} {
		plan, err := ParseMaskingPlan(raw)
		if err != nil || plan == nil || plan.Version != 0 {
			t.Fatalf("ParseMaskingPlan(%s) = %+v err=%v", raw, plan, err)
		}
	}
	// Transform forms: true / false / null / invalid.
	plan, err := ParseMaskingPlan(`{"version":1,"outputs":[
		{"name":"a","transform":true},{"name":"b","transform":false},
		{"name":"c","transform":null}]}`)
	if err != nil || plan.Outputs[0].Transform != "true" || plan.Outputs[1].Transform != "" || plan.Outputs[2].Transform != "" {
		t.Fatalf("transforms = %+v err=%v", plan, err)
	}
	if _, err := ParseMaskingPlan(`{"version":1,"outputs":[{"name":"a","transform":42}]}`); err == nil {
		t.Fatal("invalid transform must error")
	}
	// Already-decoded forms pass through.
	want := &MaskingPlan{Version: 1}
	if got, err := ParseMaskingPlan(want); err != nil || got != want {
		t.Fatalf("*MaskingPlan passthrough = %v err=%v", got, err)
	}
	if got, err := ParseMaskingPlan(*want); err != nil || got.Version != 1 {
		t.Fatalf("MaskingPlan passthrough = %+v err=%v", got, err)
	}
	// []byte forms: empty and valid.
	if got, err := ParseMaskingPlan([]byte("  ")); err != nil || got != nil {
		t.Fatalf("empty []byte = %v err=%v", got, err)
	}
	if got, err := ParseMaskingPlan([]byte(`{"version":1}`)); err != nil || got.Version != 1 {
		t.Fatalf("[]byte plan = %+v err=%v", got, err)
	}
	// Unmarshalable value and malformed JSON.
	if _, err := ParseMaskingPlan(map[string]any{"x": math.NaN()}); err == nil {
		t.Fatal("NaN plan must error")
	}
	if _, err := ParseMaskingPlan(`{not json`); err == nil {
		t.Fatal("malformed plan JSON must error")
	}
	// Strict validation: empty output name / empty path / valid strict plan.
	live := mask.NewLocal(mask.LocalConfig{})
	strict := &MaskingPlan{Version: 1, Strict: true, Outputs: []MaskingOutput{{Name: " "}}}
	if err := validateMaskingPlan(strict, true, live); err == nil {
		t.Fatal("strict empty output name must error")
	}
	strict = &MaskingPlan{Version: 1, Strict: true, Paths: []MaskingPath{{Path: " "}}}
	if err := validateMaskingPlan(strict, true, live); err == nil {
		t.Fatal("strict empty path must error")
	}
	strict = &MaskingPlan{Version: 1, Strict: true,
		Outputs: []MaskingOutput{{Name: "salary"}}, Paths: []MaskingPath{{Path: "profile.email"}}}
	if err := validateMaskingPlan(strict, true, live); err != nil {
		t.Fatalf("valid strict plan err = %v", err)
	}
	// resultData: top-level data, and no data at all.
	plan = &MaskingPlan{Version: 1, Outputs: []MaskingOutput{{Name: "salary"}}}
	result := map[string]any{"data": []map[string]any{{"salary": 100}}}
	stats := applyMaskingPlan(plan, result)
	if stats.CellsMasked != 1 {
		t.Fatalf("top-level data stats = %+v", stats)
	}
	stats = applyMaskingPlan(plan, map[string]any{"status": "success"})
	if stats.CellsMasked != 0 || !stats.PlanApplied {
		t.Fatalf("no-data stats = %+v", stats)
	}
	// Non-string scalar cells pass through walk untouched; suffix path match.
	plan = &MaskingPlan{Version: 1, Paths: []MaskingPath{{Path: "contact.email"}}}
	result = map[string]any{"results": map[string]any{"data": []map[string]any{
		{"count": 42, "profile": map[string]any{"contact": map[string]any{"email": "a@b.com"}}},
	}}}
	stats = applyMaskingPlan(plan, result)
	if stats.CellsMasked != 1 {
		t.Fatalf("suffix path stats = %+v result=%v", stats, result)
	}
}

func TestCoverage100MigrationAndTargetCases(t *testing.T) {
	// Snowflake DSN construction fails without an account locator.
	if _, err := ExecuteMigration(context.Background(), Target{}, "snowflake", "db",
		[]string{"SELECT 1"}, MigrationOptions{}); err == nil {
		t.Fatal("snowflake migration without account must error")
	}
	if got := overridePort(0); got != "" {
		t.Fatalf("overridePort(0) = %q", got)
	}
	if got := overridePort(-5); got != "" {
		t.Fatalf("overridePort(-5) = %q", got)
	}
}

func TestCoverage100WriteMongoAggregateCursorError(t *testing.T) {
	addr := covMongoServer(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := Execute(ctx, Target{Host: addr}, "mongo", "db",
		`db.users.aggregate([{"$match":{"a":1}}])`, Options{Write: true}); err == nil {
		t.Fatal("write aggregate cursor err = nil")
	}
}

func TestCoverage100UnknownPlanCases(t *testing.T) {
	plan := &MaskingPlan{Version: 1, Strict: true,
		Outputs:        []MaskingOutput{{Name: "email"}},
		UnknownOutputs: []string{"notes"},
		UnknownPaths:   []string{"profile.detail"},
		EntityTokens:   []string{"[iban]", "[date]"},
	}
	result := map[string]any{"results": map[string]any{"data": []map[string]any{{
		// Unknown by bare output name: container leaf-masks.
		"notes": map[string]any{"a": "secret", "n": nil},
		// Unknown by path suffix under a wrapper level.
		"wrap": map[string]any{"profile": map[string]any{"detail": []any{"secret", 42}}},
		// Tabular: non-string header is not tabular; walk continues.
		"odd": map[string]any{"columns": []any{7}, "rows": []any{[]any{"x"}}},
		// Tabular cases: non-row entry, nil cell, extra cell, already
		// token, unknown container cell.
		"tab": map[string]any{
			"columns": []any{"email", "notes"},
			"rows": []any{
				"not-a-row",
				[]any{nil, map[string]any{"a": "secret"}},
				[]any{"[REDACTED]", "plain", "extra"},
				[]any{"a@example.com", []map[string]any{{"a": "secret"}}},
			},
		},
	}}}}
	stats := applyMaskingPlan(plan, result)
	if !stats.PlanApplied || stats.CellsMasked == 0 {
		t.Fatalf("stats %+v", stats)
	}
	raw, _ := json.Marshal(result)
	if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "a@example.com") {
		t.Fatalf("leak in %s", raw)
	}

	// Depth cap: deeply nested unknown container collapses to token.
	deep := any("secret")
	for i := 0; i < 14; i++ {
		deep = map[string]any{"x": deep}
	}
	a := &planApplier{entityTokens: map[string]bool{"[iban]": true, "[date]": true}}
	masked, cells := a.maskUnknownValue(deep)
	if cells == 0 {
		t.Fatal("deep container must mask")
	}
	if raw, _ := json.Marshal(masked); strings.Contains(string(raw), "secret") {
		t.Fatalf("deep leak %s", raw)
	}
	// []map container shape.
	if _, cells := a.maskUnknownValue([]map[string]any{{"a": "secret"}}); cells != 1 {
		t.Fatalf("[]map cells %d", cells)
	}
	// Entity scrub cases: no tokens, empty text, invalid IBAN/date kept.
	if got := (&planApplier{}).entityScrub("Ava Chen"); got != "Ava Chen" {
		t.Fatalf("no-token scrub %q", got)
	}
	if got := a.entityScrub(""); got != "" {
		t.Fatalf("empty scrub %q", got)
	}
	if got := a.entityScrub("ref DE0012345678901234567890 on 2024-13-40"); !strings.Contains(got, "DE0012345678901234567890") || !strings.Contains(got, "2024-13-40") {
		t.Fatalf("invalid entities must stay: %q", got)
	}
	if ibanOK("DE89-3704") {
		t.Fatal("ibanOK must reject non-alphanumeric")
	}
}
