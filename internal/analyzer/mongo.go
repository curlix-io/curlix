package analyzer

import "strings"

// MongoShape is the value-free shape of one MongoDB command: command
// name, target collection, and structural facts only. Filter/update
// values, document contents, and pipeline constants never enter the
// analyzer, so findings are safe to audit and show an approver.
type MongoShape struct {
	Name       string // command name, e.g. "delete"
	Collection string // target collection ("" when unknown)
	// Documents is the number of write operations/documents in the
	// command (insert documents, update/delete entries, bulkWrite ops).
	Documents int
	// Unbounded is true when a write/delete/read carries an empty or
	// missing filter, so it can touch every document.
	Unbounded bool
	// Multi is true when the command can modify more than one document
	// (update multi, delete limit 0, or several write operations).
	Multi bool
	// Upsert is true when an update may insert a new document.
	Upsert bool
	// Remove is true for findAndModify with remove set.
	Remove bool
	// Operators are $-operator / pipeline-stage names seen anywhere in
	// the command shape (names only, never their arguments).
	Operators []string
	// BulkDeletes / BulkUpdates count bulkWrite operation kinds.
	BulkDeletes int
	BulkUpdates int
}

var mongoReadCommands = map[string]bool{
	"hello": true, "ismaster": true, "isMaster": true, "ping": true,
	"saslStart": true, "saslContinue": true, "authenticate": true,
	"getnonce": true, "logout": true, "endSessions": true,
	"refreshSessions": true, "killCursors": true, "getMore": true,
	"commitTransaction": true, "abortTransaction": true,
	"connectionStatus": true, "buildInfo": true,
	"getParameter": true, "atlasVersion": true,
}

var mongoDestructive = map[string]int{
	"drop": 70, "dropDatabase": 80, "dropIndexes": 55,
	"renameCollection": 55, "convertToCapped": 50, "compact": 40,
	"collMod": 40, "killOp": 50, "shutdown": 90, "fsync": 40,
	"replSetReconfig": 60, "setParameter": 55,
}

var mongoPrivilege = map[string]bool{
	"createUser": true, "dropUser": true, "updateUser": true,
	"grantRolesToUser": true, "revokeRolesFromUser": true,
	"createRole": true, "dropRole": true, "updateRole": true,
	"grantPrivilegesToRole": true, "revokePrivilegesFromRole": true,
}

// MongoWriteCommand reports whether a command mutates data or schema
// and must be held for approval when a statement gate is configured.
// Unknown commands are treated as writes (fail closed): a command the
// analyzer does not recognize never slips past the hold.
func MongoWriteCommand(name string) bool {
	switch name {
	case "find", "aggregate", "count", "distinct", "listCollections",
		"listIndexes", "listDatabases", "collStats", "dbStats",
		"validate", "explain", "getParameter", "whatsmyuri":
		return false
	}
	if mongoReadCommands[name] {
		return false
	}
	return true
}

// AnalyzeMongo scores one MongoDB command from its value-free shape.
func AnalyzeMongo(shape MongoShape) Result {
	name := shape.Name
	var findings []Finding
	add := func(rule string, points int, detail string) {
		findings = append(findings, Finding{Rule: rule, Points: points, Detail: detail})
	}
	switch {
	case mongoPrivilege[name]:
		add("privilege_change", 60, "changes database users, roles, or privileges")
	case mongoDestructive[name] > 0:
		add("destructive_command", mongoDestructive[name], "drops, renames, or reconfigures a database object")
	case name == "delete" || (name == "findAndModify" && shape.Remove):
		add("delete_command", 45, "deletes documents")
	case name == "bulkWrite":
		add("bulk_write", 40, "runs a batch of write operations")
		if shape.BulkDeletes > 0 {
			add("bulk_delete", 25, "batch includes delete operations")
		}
	case name == "update":
		add("update_command", 30, "updates documents")
	case name == "insert":
		add("insert_command", 25, "inserts documents")
	case name == "findAndModify":
		add("update_command", 35, "atomically modifies a document")
	case name == "createIndexes" || name == "create":
		add("schema_change", 30, "creates a collection or index")
	case name == "aggregate":
		add("aggregate_read", 10, "runs an aggregation pipeline")
	case name == "find" || name == "count" || name == "distinct":
		add("read_command", 5, "reads documents")
	case mongoReadCommands[name]:
		// Session/handshake control: no finding.
	case !MongoWriteCommand(name):
		add("read_command", 5, "reads database metadata")
	default:
		add("unknown_command", 35, "command is not recognized as a read")
	}
	if shape.Unbounded && (name == "update" || name == "delete" || name == "findAndModify") {
		add("unbounded_write", 45, "writes or deletes without a filter")
	}
	if shape.Unbounded && (name == "find" || name == "aggregate") {
		add("unbounded_read", 15, "reads without a filter")
	}
	// Unbounded already implies multi-document; scoring both would
	// push an unbounded delete to the 100 cap, where any blockAt
	// threshold blocks it outright and the hold/approve path can
	// never release it. Score the unbounded shape once (90 for an
	// unbounded delete: held at typical thresholds, not blocked).
	if shape.Multi && !shape.Unbounded && name != "bulkWrite" {
		add("multi_document_write", 15, "can modify more than one document")
	}
	if shape.Upsert {
		add("upsert", 10, "may insert a new document")
	}
	if shape.Documents > 100 {
		add("large_batch", 15, "carries more than 100 write operations")
	}
	for _, op := range shape.Operators {
		switch op {
		case "$where", "$function", "$accumulator", "eval":
			add("javascript_execution", 60, "runs server-side JavaScript")
		case "$out", "$merge":
			add("pipeline_write", 50, "aggregation pipeline writes its result")
		}
	}
	if c := strings.ToLower(shape.Collection); c != "" {
		for _, frag := range []string{"password", "passwd", "secret", "token", "ssn", "credit_card", "api_key", "private_key", "credential"} {
			if strings.Contains(c, frag) {
				add("sensitive_object", 25, "touches a credential or identity collection")
				break
			}
		}
	}
	// De-duplicate rules fired by repeated operators, keeping the first.
	seen := map[string]bool{}
	out := findings[:0]
	for _, f := range findings {
		if seen[f.Rule] {
			continue
		}
		seen[f.Rule] = true
		out = append(out, f)
	}
	return finish(out)
}
