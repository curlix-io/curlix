package nativeproxy

import (
	"log/slog"
	"strings"
)

// ProtocolPathCoverage describes a known wire-protocol path. These are static capability
// statements, not observed traffic counts and not a guarantee that a detector will find every
// sensitive value.
type ProtocolPathCoverage struct {
	Path        string `json:"path"`
	BestEffort  string `json:"best_effort"`
	Strict      string `json:"strict"`
	Limitations string `json:"limitations"`
}

// ProtocolCoverage returns the currently implemented masking boundary for one database type.
// Pass "all" (or an empty string) to return every supported protocol's entries.
func ProtocolCoverage(dbType string) []ProtocolPathCoverage {
	dbType = strings.ToLower(strings.TrimSpace(dbType))
	var out []ProtocolPathCoverage
	add := func(paths ...ProtocolPathCoverage) { out = append(out, paths...) }

	if dbType == "" || dbType == "all" || dbType == "postgres" || dbType == "postgresql" {
		add(
			ProtocolPathCoverage{Path: "Postgres text-format DataRow values", BestEffort: "maskable", Strict: "maskable", Limitations: "Eligible free-text values reach configured maskers; supported typed field rules may also apply. Detection misses remain possible."},
			ProtocolPathCoverage{Path: "Postgres ErrorResponse and NoticeResponse free-text fields", BestEffort: "maskable", Strict: "maskable", Limitations: "Message, detail, hint, internal query, and context fields are masked; structural fields are preserved."},
			ProtocolPathCoverage{Path: "Postgres NotificationResponse payload", BestEffort: "maskable", Strict: "maskable", Limitations: "The payload is masked; backend PID and channel name are preserved."},
			ProtocolPathCoverage{Path: "Postgres binary-format text/bpchar/varchar DataRow values", BestEffort: "maskable", Strict: "maskable", Limitations: "These built-in types use raw text bytes in binary format and can be inspected without type-specific decoding."},
			ProtocolPathCoverage{Path: "Postgres binary-format date/time DataRow values", BestEffort: "maskable", Strict: "maskable", Limitations: "Confirmed PathOverlay labels on date/time/timestamp/timestamptz/timetz use type-valid epoch or UTC-midnight placeholders, re-encoded to native int32/int64 binary values; interval uses a zero 16-byte representation. Content detectors and flat overlays do not inspect typed date/time values."},
			ProtocolPathCoverage{Path: "Postgres binary-format bool DataRow values", BestEffort: "maskable", Strict: "maskable", Limitations: "Confirmed PathOverlay labels use the canonical false placeholder, re-encoded to PostgreSQL's one-byte bool representation. Content detectors and flat overlays do not inspect typed bool values."},
			ProtocolPathCoverage{Path: "Postgres binary-format UUID DataRow values", BestEffort: "maskable", Strict: "maskable", Limitations: "Confirmed PathOverlay labels use the canonical all-zero UUID placeholder, re-encoded to the native 16-byte UUID representation. Content detectors and flat overlays do not inspect typed UUID values."},
			ProtocolPathCoverage{Path: "Postgres binary-format numeric DataRow values", BestEffort: "maskable", Strict: "maskable", Limitations: "Confirmed PathOverlay labels on int2/int4/int8, oid, float4/float8, and numeric use native zero placeholders. Content detectors and flat overlays do not inspect typed numeric values."},
			ProtocolPathCoverage{Path: "Postgres other binary-format DataRow values", BestEffort: "passed_through", Strict: "rejected", Limitations: "Binary encodings outside text, bpchar, varchar, bool, date/time/timestamp/timestamptz/interval/timetz, UUID, and the listed numeric OIDs are not decoded; strict mode rejects their RowDescription."},
			ProtocolPathCoverage{Path: "Postgres COPY OUT, CopyBoth, CopyData, replication, and FunctionCallResponse", BestEffort: "passed_through", Strict: "rejected", Limitations: "These payloads are not decoded into maskable DataRows. Strict mode rejects the listed response message types."},
			ProtocolPathCoverage{Path: "Postgres other non-DataRow protocol messages", BestEffort: "passed_through", Strict: "passed_through", Limitations: "Protocol messages outside the explicitly rejected COPY/function-call set are forwarded without row masking."},
		)
	}
	if dbType == "" || dbType == "all" || dbType == "mysql" {
		add(
			ProtocolPathCoverage{Path: "MySQL COM_QUERY text-protocol result rows", BestEffort: "maskable", Strict: "maskable", Limitations: "Successfully parsed rows and eligible free-text columns reach configured maskers; detection misses remain possible."},
			ProtocolPathCoverage{Path: "MySQL ERR packet message", BestEffort: "maskable", Strict: "maskable", Limitations: "Free-text error message is masked while error code and optional SQLSTATE are preserved."},
			ProtocolPathCoverage{Path: "MySQL COM_STMT_EXECUTE binary result rows", BestEffort: "maskable", Strict: "maskable", Limitations: "Supported binary types are decoded and eligible free-text values are masked; unknown or malformed rows pass through in best-effort and are rejected in strict mode."},
			ProtocolPathCoverage{Path: "MySQL COM_STMT_FETCH binary cursor rows", BestEffort: "maskable", Strict: "maskable", Limitations: "Rows use metadata cached from the matching COM_STMT_EXECUTE response; eligible free-text values and confirmed labels on supported typed columns are masked. Missing or malformed metadata passes through in best-effort and is rejected in strict mode."},
			ProtocolPathCoverage{Path: "MySQL confirmed typed-column labels in prepared-statement binary results", BestEffort: "maskable", Strict: "maskable", Limitations: "Confirmed labels on numeric, DATE/NEWDATE, TIMESTAMP/DATETIME, and TIME columns use native binary placeholders. Ambiguous or unsupported wire types remain unchanged rather than being guessed."},
			ProtocolPathCoverage{Path: "MySQL client-side TLS without agent TLS termination", BestEffort: "passed_through", Strict: "rejected", Limitations: "Encrypted client traffic cannot be inspected by the transparent proxy."},
			ProtocolPathCoverage{Path: "MySQL field-list, binlog-dump, table-dump, clone, and group-replication stream commands", BestEffort: "passed_through", Strict: "rejected", Limitations: "These data-bearing or streaming command paths are not decoded for masking; strict mode rejects them."},
			ProtocolPathCoverage{Path: "MySQL unknown or unsupported command types", BestEffort: "passed_through", Strict: "rejected", Limitations: "Strict mode uses a positive command allowlist; commands without a known masking or control response contract are rejected."},
			ProtocolPathCoverage{Path: "MySQL empty or fragmented client command packets", BestEffort: "passed_through", Strict: "rejected", Limitations: "Strict mode rejects empty command packets and packets at the MySQL maximum fragment size rather than forwarding an incompletely inspected command."},
			ProtocolPathCoverage{Path: "MySQL LOCAL INFILE upload requests", BestEffort: "passed_through", Strict: "rejected", Limitations: "The file-upload stream is not inspected; strict mode rejects the server's LOCAL INFILE request before the client can upload data."},
			ProtocolPathCoverage{Path: "MySQL oversized, fragmented, or unparseable result metadata/rows", BestEffort: "passed_through", Strict: "rejected", Limitations: "Best-effort preserves passthrough behavior. Strict mode rejects fragmented packets, malformed result metadata/rows, unavailable cursor metadata, and rows it cannot safely decode."},
		)
	}
	if dbType == "" || dbType == "all" || dbType == "mongodb" || dbType == "mongo" {
		add(
			ProtocolPathCoverage{Path: "MongoDB supported OP_MSG cursor batches and document sequences", BestEffort: "maskable", Strict: "maskable", Limitations: "Only supported BSON result values are transformed. Best-effort preserves unsupported data-bearing BSON types unchanged; strict mode rejects Binary, Regex, DBPointer, JavaScript, Symbol, and Code-with-scope values rather than forwarding them uninspected. Detection misses remain possible."},
			ProtocolPathCoverage{Path: "MongoDB supported OP_MSG non-cursor results", BestEffort: "maskable", Strict: "maskable", Limitations: "Supported findAndModify values, distinct values, inline mapReduce results, and known error text fields are masked."},
			ProtocolPathCoverage{Path: "MongoDB bulkWrite multi-namespace result cursors", BestEffort: "maskable", Strict: "maskable", Limitations: "Supported OP_MSG ops/nsInfo document sequences or embedded arrays map each result idx to its target collection, including getMore batches. Malformed or unsupported mappings remain unresolved in best-effort and are rejected in strict mode; strict also rejects missing/unknown result indexes or an untracked getMore cursor."},
			ProtocolPathCoverage{Path: "MongoDB non-OP_MSG opcodes (including OP_REPLY)", BestEffort: "passed_through", Strict: "rejected", Limitations: "Strict mode rejects unsupported client and server opcodes."},
			ProtocolPathCoverage{Path: "MongoDB malformed OP_MSG response sections/BSON", BestEffort: "passed_through", Strict: "rejected", Limitations: "Best-effort preserves the original message; strict mode rejects malformed response parsing."},
			ProtocolPathCoverage{Path: "MongoDB unrecognized or malformed OP_MSG client command shape", BestEffort: "passed_through", Strict: "rejected", Limitations: "Best-effort forwards requests byte-identically. Strict mode rejects malformed or unrecognized commands unless they are in the explicit connection/session-control allowlist; supported data and collection-scoped metadata commands must resolve collection identity. Collectionless aggregate commands intentionally remain unresolved."},
		)
	}
	if dbType == "" || dbType == "all" || dbType == "mssql" {
		add(
			ProtocolPathCoverage{Path: "MSSQL TDS SQLBatch/RPC statement gate", BestEffort: "maskable", Strict: "maskable", Limitations: "SQLBatch text and RPC procedure/embedded text are scored by the local analyzer and held/blocked when the statement gate is configured. Client auth is forwarded verbatim. In strict mode prelogin is negotiated up to TDS TLS and terminated on both hops when client and server support encryption (ephemeral client certificate unless configured; upstream verification opt-in), so encrypted sessions stay inspectable; plaintext fallback only when encryption is unsupported."},
			ProtocolPathCoverage{Path: "MSSQL COLMETADATA/ROW character values", BestEffort: "maskable", Strict: "maskable", Limitations: "BIGVARCHAR/BIGCHAR/BIGNVARCHAR/BIGNCHAR values in ROW/NBCROW tokens reach configured maskers. Other supported fixed/nullable types are length-skipped unmasked; unknown tokens/types pass through in best-effort and are rejected in strict mode. ERROR/INFO message text is not masked yet."},
		)
	}
	if dbType == "" || dbType == "all" || dbType == "snowflake" {
		add(
			ProtocolPathCoverage{Path: "Snowflake native wire protocol", BestEffort: "not_supported", Strict: "not_supported", Limitations: "Snowflake is handled through HTTPS/REST one-shot execution, not a transparent native wire proxy."},
		)
	}
	return out
}

// logProtocolCoverage emits the static protocol capability matrix at startup. It deliberately
// labels the output as static metadata: it is not a per-session counter or evidence that every
// returned value was inspected.
func logProtocolCoverage(logger *slog.Logger, dbType string) {
	if logger == nil {
		logger = slog.Default()
	}
	paths := ProtocolCoverage(dbType)
	logger.Info("protocol coverage is a static capability summary, not per-session telemetry", "database", dbType, "paths", paths)
}
