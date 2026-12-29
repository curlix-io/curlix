package dbexec

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/curlix-io/curlix/internal/agent"
	"github.com/curlix-io/curlix/internal/agent/dbquery"
	"github.com/curlix-io/curlix/internal/mask"
)

const (
	ToolDBQueryPostgres  = "db_query_postgres"
	ToolDBQueryMySQL     = "db_query_mysql"
	ToolDBQueryMongo     = "db_query_mongo"
	ToolDBQuerySnowflake = "db_query_snowflake"

	// ToolDBExecuteWrite is a distinct write-capable tool, separate from the always-read-only
	// db_query_* tools above (whose EnforceReadOnly:true in run() never changes). Whether a given
	// statement should be allowed here is Curlix's own allow/deny decision made before dispatch —
	// this handler runs whatever statement it's given, unmodified, via dbquery's write path
	// (ExecContext for SQL, direct CRUD/aggregate calls for Mongo). See internal/agent/dbquery/write.go.
	ToolDBExecuteWrite = "db_execute_write"
)

// executeQuery is a seam so handler success paths can be tested without a live database.
var executeQuery = dbquery.Execute

// Options configures db_query_* handlers on the agent.
type Options struct {
	Targets          []dbquery.Target
	FallbackUser     string
	FallbackPassword string
	Masker           mask.Masker
	MaxRows          int
	QueryTimeout     time.Duration
	// OrgID scopes path-/table-aware masking labels (see dbquery.Options.OrgID). Empty disables
	// that scoping without otherwise affecting masking.
	OrgID string
	// IdempotencyTTL / IdempotencyMaxEntries bound runWrite's idempotency-key cache (see
	// idempotency.go). Zero/negative values fall back to defaultIdempotencyTTL /
	// defaultIdempotencyMaxEntries in newIdempotencyCache.
	IdempotencyTTL        time.Duration
	IdempotencyMaxEntries int
}

// Executor runs one-shot DB statements for POST /query/exec.
type Executor struct {
	opts Options
	idem *idempotencyCache
}

// New builds an Executor with defaults applied.
func New(opts Options) Executor {
	if opts.MaxRows <= 0 {
		opts.MaxRows = 1000
	}
	if opts.QueryTimeout <= 0 {
		opts.QueryTimeout = 60 * time.Second
	}
	return Executor{
		opts: opts,
		idem: newIdempotencyCache(opts.IdempotencyTTL, opts.IdempotencyMaxEntries),
	}
}

// Register wires db_query_{postgres,mysql,mongo,snowflake} and db_execute_write into the
// agent registry.
func Register(reg *agent.Registry, opts Options) {
	e := New(opts)
	reg.Register(ToolDBQueryPostgres, e.runPostgres)
	reg.Register(ToolDBQueryMySQL, e.runMySQL)
	reg.Register(ToolDBQueryMongo, e.runMongo)
	reg.Register(ToolDBQuerySnowflake, e.runSnowflake)
	reg.Register(ToolDBExecuteWrite, e.runWrite)
}

func (e Executor) runPostgres(ctx context.Context, args map[string]any) (agent.Result, error) {
	return e.run(ctx, "postgres", args)
}

func (e Executor) runMySQL(ctx context.Context, args map[string]any) (agent.Result, error) {
	return e.run(ctx, "mysql", args)
}

func (e Executor) runMongo(ctx context.Context, args map[string]any) (agent.Result, error) {
	return e.run(ctx, "mongo", args)
}

func (e Executor) runSnowflake(ctx context.Context, args map[string]any) (agent.Result, error) {
	return e.run(ctx, "snowflake", args)
}

func (e Executor) run(ctx context.Context, dbType string, args map[string]any) (agent.Result, error) {
	database := strArg(args, "database")
	scope := strArg(args, "connection_scope")
	statement := strArg(args, "statement")
	if database == "" || statement == "" {
		return agent.ErrorResult(toolName(dbType), "database and statement are required"), nil
	}
	readOnly := boolArg(args, "read_only", true)
	maxRows := intArg(args, "max_rows", e.opts.MaxRows)
	plan, err := dbquery.ParseMaskingPlan(args["masking_plan"])
	if err != nil {
		return agent.ErrorResult(toolName(dbType), err.Error()), nil
	}
	// SQL/Mongo callers of db_query_* don't send this argument, and dbquery ignores it for them.

	target, ok := resolveTarget(e.opts.Targets, dbType, scope, database, args)
	if !ok {
		slog.Warn("db_query no local target", "db_type", dbType, "scope", scope, "database", database, "targets", len(e.opts.Targets))
		return agent.ErrorResult(toolName(dbType), fmt.Sprintf("no local target for %s/%s/%s", dbType, scope, database)), nil
	}
	slog.Info("db_query dispatch", "db_type", dbType, "scope", scope, "database", database, "target_host", target.Host, "target_db", target.DatabaseName)

	raw, err := executeQuery(ctx, target, dbType, database, statement, dbquery.Options{
		FallbackUser:     e.opts.FallbackUser,
		FallbackPassword: e.opts.FallbackPassword,
		Masker:           e.opts.Masker,
		ApplyPII:         true,
		MaskingPlan:      plan,
		MaxRows:          maxRows,
		Timeout:          e.opts.QueryTimeout,
		EnforceReadOnly:  readOnly,
		OrgID:            e.opts.OrgID,
	})
	if err != nil {
		slog.Warn("db_query execute failed", "db_type", dbType, "database", database, "err", err.Error())
		return agent.ErrorResult(toolName(dbType), err.Error()), nil
	}

	rows := extractRows(raw)
	slog.Info("db_query ok", "db_type", dbType, "database", database, "rows", len(rows))
	result := agent.Result{
		"ok":        true,
		"tool":      toolName(dbType),
		"result":    rows,
		"row_count": len(rows),
	}
	if stats, ok := raw["masking_stats"]; ok {
		result["masking_stats"] = stats
	}
	return result, nil
}

// runWrite executes a write statement dispatched to db_execute_write. Unlike run() above, it does
// not apply PII masking unless a masking_plan is sent (then any returning rows are plan-masked in
// dbquery.Execute before return) and never sets
// EnforceReadOnly — the statement runs exactly as given via dbquery.Options{Write: true}. Curlix's
// allow/deny decision, made before this call was dispatched, is the only gate; the agent does not
// re-derive it from the statement's shape.
//
// A "dry_run" arg (default false) short-circuits before dbquery.Execute: the target/args are still
// resolved and validated (so a genuine "no local target" error still surfaces), but no statement
// ever reaches the database. Mirrors querytransport's existing ExecuteAssignment.DryRun behavior
// for the Query Gateway session path — this is the equivalent for the Agent Gateway dispatch
// path db_execute_write runs on.
func (e Executor) runWrite(ctx context.Context, args map[string]any) (agent.Result, error) {
	dbType := strArg(args, "db_type")
	database := strArg(args, "database")
	scope := strArg(args, "connection_scope")
	statement := strArg(args, "statement")
	if dbType == "" || database == "" || statement == "" {
		return agent.ErrorResult(ToolDBExecuteWrite, "db_type, database and statement are required"), nil
	}
	plan, err := dbquery.ParseMaskingPlan(args["masking_plan"])
	if err != nil {
		return agent.ErrorResult(ToolDBExecuteWrite, err.Error()), nil
	}

	// Idempotency-Key (see idempotency.go and root CLAUDE.md's "dry_run + Idempotency-Key on
	// sensitive writes" rule): a retry carrying the same key as a prior successful call returns
	// that call's result without re-executing — checked before target resolution so a cache hit
	// never depends on the target still being resolvable. Absent key skips this entirely — dedup
	// is opt-in per call, not a default the caller can't turn off.
	idemKey := strArg(args, "idempotency_key")
	var idemHash string
	if idemKey != "" {
		idemHash = requestHash(dbType, database, statement)
		if plan != nil {
			planJSON, _ := json.Marshal(args["masking_plan"])
			idemHash = requestHash(dbType, database, statement+"\x00masking_plan:"+string(planJSON))
		}
		if cached, hit, conflict := e.idem.get(idemKey, idemHash); hit {
			return cached, nil
		} else if conflict {
			return agent.ErrorResult(ToolDBExecuteWrite, "idempotency_key reused with a different db_type/database/statement"), nil
		}
	}

	target, ok := resolveTarget(e.opts.Targets, dbType, scope, database, args)
	if !ok {
		return agent.ErrorResult(ToolDBExecuteWrite, fmt.Sprintf("no local target for %s/%s/%s", dbType, scope, database)), nil
	}

	if boolArg(args, "dry_run", false) {
		return agent.Result{
			"ok":     true,
			"tool":   ToolDBExecuteWrite,
			"status": "dry_run",
			"results": map[string]any{
				"message": "validated locally, not executed",
			},
		}, nil
	}

	raw, err := executeQuery(ctx, target, dbType, database, statement, dbquery.Options{
		FallbackUser:     e.opts.FallbackUser,
		FallbackPassword: e.opts.FallbackPassword,
		Masker:           e.opts.Masker,
		ApplyPII:         plan != nil,
		MaskingPlan:      plan,
		Timeout:          e.opts.QueryTimeout,
		Write:            true,
		OrgID:            e.opts.OrgID,
	})
	if err != nil {
		return agent.ErrorResult(ToolDBExecuteWrite, err.Error()), nil
	}

	results, _ := raw["results"].(map[string]any)
	result := agent.Result{
		"ok":      true,
		"tool":    ToolDBExecuteWrite,
		"results": results,
	}
	if stats, ok := raw["masking_stats"]; ok {
		result["masking_stats"] = stats
	}
	if idemKey != "" {
		e.idem.put(idemKey, idemHash, result)
	}
	return result, nil
}

// resolveTarget prefers a per-call "connection" override (see dbquery.TargetFromOverride) pushed
// alongside the dispatch over the agent's static Targets list — this is what lets a database
// the control plane resolved fresh (e.g. one added after the agent's last deploy, or one
// identified by a Data-sources connection name rather than a static aws_account_id/database_name
// pair) actually work, instead of always requiring a matching static-target entry. Falls back to
// dbquery.Resolve when no valid override is present, so an agent relying purely on static
// Targets/CURLIX_AGENT_GATEWAY_TARGETS config is unaffected.
func resolveTarget(targets []dbquery.Target, dbType, scope, database string, args map[string]any) (dbquery.Target, bool) {
	if conn, ok := args["connection"].(map[string]any); ok {
		if t, ok := dbquery.TargetFromOverride(dbType, database, conn); ok {
			return t, true
		}
	}
	return dbquery.Resolve(targets, dbType, scope, database)
}

func toolName(dbType string) string {
	if dbType == "mongo" {
		return ToolDBQueryMongo
	}
	return "db_query_" + dbType
}

func extractRows(raw map[string]any) []map[string]any {
	if res, ok := raw["results"].(map[string]any); ok {
		if data, ok := res["data"].([]map[string]any); ok {
			return data
		}
		if data, ok := res["data"].([]any); ok {
			out := make([]map[string]any, 0, len(data))
			for _, row := range data {
				if m, ok := row.(map[string]any); ok {
					out = append(out, m)
				}
			}
			return out
		}
	}
	return nil
}

func strArg(args map[string]any, key string) string {
	v, ok := args[key]
	if !ok || v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func boolArg(args map[string]any, key string, def bool) bool {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return def
}

func intArg(args map[string]any, key string, def int) int {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		var n int
		if _, err := fmt.Sscanf(strings.TrimSpace(x), "%d", &n); err == nil && n > 0 {
			return n
		}
	}
	return def
}
