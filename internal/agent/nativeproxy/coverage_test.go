package nativeproxy

import (
	"strings"
	"testing"
)

func coveragePath(t *testing.T, paths []ProtocolPathCoverage, name string) ProtocolPathCoverage {
	t.Helper()
	for _, path := range paths {
		if path.Path == name {
			return path
		}
	}
	t.Fatalf("coverage path %q not found", name)
	return ProtocolPathCoverage{}
}

func TestProtocolCoverageMatchesPostgresStrictBehavior(t *testing.T) {
	paths := ProtocolCoverage("postgres")
	binaryText := coveragePath(t, paths, "Postgres binary-format text/bpchar/varchar DataRow values")
	if binaryText.BestEffort != "maskable" || binaryText.Strict != "maskable" {
		t.Fatalf("binary text DataRow coverage = %+v", binaryText)
	}
	binaryDateTime := coveragePath(t, paths, "Postgres binary-format date/time DataRow values")
	if binaryDateTime.BestEffort != "maskable" || binaryDateTime.Strict != "maskable" {
		t.Fatalf("binary date/time DataRow coverage = %+v", binaryDateTime)
	}
	binaryBool := coveragePath(t, paths, "Postgres binary-format bool DataRow values")
	if binaryBool.BestEffort != "maskable" || binaryBool.Strict != "maskable" {
		t.Fatalf("binary bool DataRow coverage = %+v", binaryBool)
	}
	binaryUUID := coveragePath(t, paths, "Postgres binary-format UUID DataRow values")
	if binaryUUID.BestEffort != "maskable" || binaryUUID.Strict != "maskable" {
		t.Fatalf("binary UUID DataRow coverage = %+v", binaryUUID)
	}
	binaryNumeric := coveragePath(t, paths, "Postgres binary-format numeric DataRow values")
	if binaryNumeric.BestEffort != "maskable" || binaryNumeric.Strict != "maskable" {
		t.Fatalf("binary numeric DataRow coverage = %+v", binaryNumeric)
	}
	binaryOther := coveragePath(t, paths, "Postgres other binary-format DataRow values")
	if binaryOther.BestEffort != "passed_through" || binaryOther.Strict != "rejected" {
		t.Fatalf("other binary DataRow coverage = %+v", binaryOther)
	}
	copy := coveragePath(t, paths, "Postgres COPY OUT, CopyBoth, CopyData, replication, and FunctionCallResponse")
	if copy.BestEffort != "passed_through" || copy.Strict != "rejected" {
		t.Fatalf("COPY coverage = %+v", copy)
	}
	other := coveragePath(t, paths, "Postgres other non-DataRow protocol messages")
	if other.Strict != "passed_through" {
		t.Fatalf("other protocol message coverage = %+v", other)
	}
}

func TestProtocolCoverageMatchesMySQLStrictBehavior(t *testing.T) {
	paths := ProtocolCoverage("mysql")
	for _, name := range []string{
		"MySQL COM_QUERY text-protocol result rows",
		"MySQL ERR packet message",
		"MySQL COM_STMT_EXECUTE binary result rows",
		"MySQL COM_STMT_FETCH binary cursor rows",
	} {
		path := coveragePath(t, paths, name)
		if path.BestEffort != "maskable" || path.Strict != "maskable" {
			t.Fatalf("%s coverage = %+v", name, path)
		}
	}
	tls := coveragePath(t, paths, "MySQL client-side TLS without agent TLS termination")
	if tls.BestEffort != "passed_through" || tls.Strict != "rejected" {
		t.Fatalf("TLS coverage = %+v", tls)
	}
	streams := coveragePath(t, paths, "MySQL field-list, binlog-dump, table-dump, clone, and group-replication stream commands")
	if streams.BestEffort != "passed_through" || streams.Strict != "rejected" {
		t.Fatalf("stream command coverage = %+v", streams)
	}
	fallback := coveragePath(t, paths, "MySQL oversized, fragmented, or unparseable result metadata/rows")
	if fallback.BestEffort != "passed_through" || fallback.Strict != "rejected" {
		t.Fatalf("result fallback coverage = %+v", fallback)
	}
	typedBinary := coveragePath(t, paths, "MySQL confirmed typed-column labels in prepared-statement binary results")
	if typedBinary.BestEffort != "maskable" || typedBinary.Strict != "maskable" {
		t.Fatalf("typed binary label coverage = %+v", typedBinary)
	}
	unknown := coveragePath(t, paths, "MySQL unknown or unsupported command types")
	if unknown.BestEffort != "passed_through" || unknown.Strict != "rejected" {
		t.Fatalf("unknown command coverage = %+v", unknown)
	}
	localInfile := coveragePath(t, paths, "MySQL LOCAL INFILE upload requests")
	if localInfile.BestEffort != "passed_through" || localInfile.Strict != "rejected" {
		t.Fatalf("LOCAL INFILE coverage = %+v", localInfile)
	}
	fragmented := coveragePath(t, paths, "MySQL empty or fragmented client command packets")
	if fragmented.BestEffort != "passed_through" || fragmented.Strict != "rejected" {
		t.Fatalf("fragmented command coverage = %+v", fragmented)
	}
}

func TestProtocolCoverageReportsMongoUnknownCommandStrictRejection(t *testing.T) {
	paths := ProtocolCoverage("mongodb")
	opReply := coveragePath(t, paths, "MongoDB non-OP_MSG opcodes (including OP_REPLY)")
	if opReply.BestEffort != "passed_through" || opReply.Strict != "rejected" {
		t.Fatalf("OP_REPLY coverage = %+v", opReply)
	}
	bulkWrite := coveragePath(t, paths, "MongoDB bulkWrite multi-namespace result cursors")
	if bulkWrite.BestEffort != "maskable" || bulkWrite.Strict != "maskable" {
		t.Fatalf("bulkWrite coverage = %+v", bulkWrite)
	}
	unknown := coveragePath(t, paths, "MongoDB unrecognized or malformed OP_MSG client command shape")
	if unknown.BestEffort != "passed_through" || unknown.Strict != "rejected" {
		t.Fatalf("unknown command coverage = %+v", unknown)
	}
	values := coveragePath(t, paths, "MongoDB supported OP_MSG cursor batches and document sequences")
	if values.BestEffort != "maskable" || values.Strict != "maskable" ||
		!strings.Contains(values.Limitations, "strict mode rejects Binary, Regex, DBPointer") {
		t.Fatalf("unsupported BSON value coverage is inaccurate: %+v", values)
	}
}

func TestProtocolCoverageAllIncludesSupportedProtocols(t *testing.T) {
	paths := ProtocolCoverage("all")
	for _, name := range []string{
		"Postgres text-format DataRow values",
		"MySQL COM_QUERY text-protocol result rows",
		"MongoDB supported OP_MSG cursor batches and document sequences",
		"Snowflake native wire protocol",
	} {
		coveragePath(t, paths, name)
	}
}
