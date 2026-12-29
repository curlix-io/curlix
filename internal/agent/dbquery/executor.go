package dbquery

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/pathlabel/label"
	"go.mongodb.org/mongo-driver/mongo"
)

// Seams so query paths can be driven by fake drivers / failing connects in tests.
var (
	sqlOpen      = sql.Open
	mongoConnect = mongo.Connect
	// rowsColumns is a seam: (*sql.Rows).Columns only errors on a closed Rows,
	// which the query paths below never produce.
	rowsColumns = func(r *sql.Rows) ([]string, error) { return r.Columns() }
	// rowsScan is a seam: scanning into *any destinations of matching count
	// cannot fail with a conforming driver.
	rowsScan = func(r *sql.Rows, dest ...any) error { return r.Scan(dest...) }
)

// Options configures local query execution.
type Options struct {
	FallbackUser     string
	FallbackPassword string
	Masker           mask.Masker
	ApplyPII         bool
	// MaskingPlan, when set, is the control plane's lineage/masking decision for this statement,
	// enforced in-process on the response before Execute returns (see masking_plan.go): classified
	// outputs/paths are replaced whole-cell after the Masker chain, the statement is untouched,
	// and masking_stats (counts only) is attached to the result. A plan that cannot be enforced
	// (unsupported version, ApplyPII off, or a strict plan with no live masking chain / unknown
	// lineage over classified sources) fails before the statement runs.
	MaskingPlan     *MaskingPlan
	MaxRows         int
	Timeout         time.Duration
	EnforceReadOnly bool
	// Write, when true, runs statement as a write instead of a read: SQL goes through ExecContext
	// (rows-affected, not a result set) and Mongo statements are parsed as a CRUD/write operation
	// rather than find/aggregate. Mutually exclusive with EnforceReadOnly — Execute rejects a caller
	// that sets both, since which one wins would otherwise depend on read order in Execute's checks.
	// The statement itself is never inspected or classified here: this package draws the read/write
	// line by which entry point the caller uses, not by keyword-matching the statement text — that
	// classification is the control plane's job (see internal/agent/dbexec's db_execute_write, gated
	// by Curlix's own allow/deny decision before dispatch, not by a local keyword list here).
	Write bool
	// OrgID scopes the mask.Column.ObjectID built for each query (see objectID), so a path-scoped
	// label store never leaks labels across tenants (pathlabel design doc §3.2.1). Empty disables
	// path-scoped/table-scoped masking for the query (mask.Column.ObjectID is left empty, which
	// PathOverlay treats as "no label available" and falls back to bare-key matching).
	OrgID string
	// Detector, when set, is run against each text leaf's pre-mask value to propose path-scoped PII
	// labels for review (see internal/pathlabel). Optional — proposals are only generated when both
	// Detector and ProposeStore are set; nil either one disables proposing without affecting masking
	// itself. mask.Remote implements this (its /analyze call, reused rather than adding a second
	// detection pass).
	Detector interface {
		Detect(ctx context.Context, text string) (category string, confidence float64, ok bool)
	}
	// ProposeStore receives SourceProposed labels from Detector's positive matches. Typically the
	// same pathlabel/remotestore.Store backing the PathOverlay masker in this chain, but kept as a
	// separate field (rather than trying to unwrap it from Masker) since Masker is an opaque Chain.
	ProposeStore label.Store
	// SampleCollector, when set, receives every text leaf's pre-mask value keyed by its resolved
	// ObjectID/FieldPath, independent of whether Detector fires — this is the sample source for an
	// AI classifier scan (internal/pathlabel/trafficsampler.Buffer implements this), so classification
	// needs no second, dedicated read-only DSN to sample from (see
	// docs/AI_PATH_LABELLING_DESIGN.md §5.2). Optional; nil disables collection without affecting
	// masking or Detector-based proposing.
	SampleCollector interface {
		Observe(objectID, fieldPath, value string)
	}
}

// objectID builds the opaque, tenant-scoped identifier mask.Column.ObjectID carries for a query
// against one table/collection, e.g. "org1:postgres:orders". Returns "" when OrgID is unset.
func objectID(orgID, dbType, database, tableOrCollection string) string {
	if orgID == "" {
		return ""
	}
	return orgID + ":" + normalizeDBType(dbType) + ":" + database + ":" + tableOrCollection
}

func (o Options) withDefaults() Options {
	if o.MaxRows <= 0 {
		o.MaxRows = 1000
	}
	if o.Timeout <= 0 {
		o.Timeout = 60 * time.Second
	}
	return o
}

// Result is the tabular execute payload shared by Query dispatch and db_query_* tools.
type Result struct {
	Status  string           `json:"status"`
	Results map[string]any   `json:"results,omitempty"`
	Data    []map[string]any `json:"data,omitempty"`
	Columns []string         `json:"columns,omitempty"`
}

// Execute runs a statement against a resolved target.
func Execute(ctx context.Context, target Target, dbType, database, statement string, opts Options) (map[string]any, error) {
	opts = opts.withDefaults()
	if opts.EnforceReadOnly && opts.Write {
		return nil, fmt.Errorf("dbquery: EnforceReadOnly and Write are mutually exclusive")
	}
	if opts.EnforceReadOnly {
		switch normalizeDBType(dbType) {
		case "mongo":
			if err := enforceReadOnlyMongo(statement); err != nil {
				return nil, err
			}
		default:
			if err := enforceReadOnlySQL(statement); err != nil {
				return nil, err
			}
		}
	}
	// A masking plan that cannot be enforced fails the session before the statement runs, so no
	// unmasked rows are ever produced (strict fail-closed; see validateMaskingPlan).
	if err := validateMaskingPlan(opts.MaskingPlan, opts.ApplyPII, opts.Masker); err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	masker := opts.Masker
	if !opts.ApplyPII {
		masker = nil
	}

	var result map[string]any
	var err error
	if opts.Write {
		switch normalizeDBType(dbType) {
		case "postgres":
			result, err = executeWriteSQL(runCtx, target, "postgres", database, statement, opts)
		case "mysql":
			result, err = executeWriteSQL(runCtx, target, "mysql", database, statement, opts)
		case "mongo":
			result, err = executeWriteMongo(runCtx, target, database, statement, opts)
		default:
			return nil, fmt.Errorf("unsupported db_type %q for write execution", dbType)
		}
	} else {
		switch normalizeDBType(dbType) {
		case "postgres":
			result, err = executePostgres(runCtx, target, database, statement, opts, masker)
		case "mysql":
			result, err = executeMySQL(runCtx, target, database, statement, opts, masker)
		case "mongo":
			result, err = executeMongo(runCtx, target, database, statement, opts, masker)
		case "snowflake":
			result, err = executeSnowflake(runCtx, target, database, statement, opts, masker)
		default:
			return nil, fmt.Errorf("unsupported db_type %q", dbType)
		}
	}
	if err != nil {
		return nil, err
	}
	if opts.MaskingPlan != nil {
		// Plan enforcement runs last, in memory, over whatever rows/documents came back
		// (including write-returning rows) — after/alongside the entity/overlay chain above.
		result["masking_stats"] = applyMaskingPlan(opts.MaskingPlan, result).asMap()
	}
	return result, nil
}

func creds(target Target, fallbackUser, fallbackPass string) (user, pass string) {
	user = strings.TrimSpace(target.User)
	if user == "" {
		user = strings.TrimSpace(fallbackUser)
	}
	pass = target.Password
	if pass == "" {
		pass = fallbackPass
	}
	return user, pass
}

func urlEscape(s string) string {
	r := strings.NewReplacer("@", "%40", ":", "%3A", "/", "%2F")
	return r.Replace(s)
}

func normalizeVal(v any) any {
	switch x := v.(type) {
	case []byte:
		return string(x)
	default:
		return v
	}
}

func tabularResult(cols []string, rows []map[string]any) map[string]any {
	return map[string]any{
		"status": "success",
		"results": map[string]any{
			"data":    rows,
			"columns": cols,
		},
	}
}

func capRows(rows []map[string]any, max int) []map[string]any {
	if max <= 0 || len(rows) <= max {
		return rows
	}
	return rows[:max]
}

var errEmptyQuery = errors.New("empty query")
