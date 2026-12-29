package analyzer

import "strings"

// GRPCMethodKind classifies a gRPC method by its verb: read methods
// fetch state, write methods mutate it, and anything unrecognized is
// unknown (callers treat unknown as a write, fail closed).
type GRPCMethodKind string

const (
	GRPCRead    GRPCMethodKind = "read"
	GRPCWrite   GRPCMethodKind = "write"
	GRPCUnknown GRPCMethodKind = "unknown"
)

var grpcReadVerbs = []string{
	"get", "list", "watch", "search", "describe", "read", "check",
	"validate", "count", "exists", "health", "ping", "fetch", "query",
	"lookup", "resolve", "export", // export is scored separately below
}

var grpcWriteVerbs = []string{
	"create", "update", "delete", "remove", "write", "set", "put",
	"patch", "insert", "upsert", "drop", "purge", "destroy", "revoke",
	"grant", "rotate", "reset", "send", "publish", "execute", "run",
	"apply", "deploy", "restart", "stop", "start", "cancel", "approve",
	"reject", "transfer", "pay", "charge", "refund",
}

// GRPCMethodName splits "/pkg.Service/Method" into service and method.
// A malformed name yields empty strings.
func GRPCMethodName(full string) (service, method string) {
	trimmed := strings.TrimPrefix(full, "/")
	slash := strings.LastIndex(trimmed, "/")
	if slash <= 0 || slash == len(trimmed)-1 {
		return "", ""
	}
	return trimmed[:slash], trimmed[slash+1:]
}

func grpcVerb(method string) string {
	lower := strings.ToLower(method)
	// The verb is the leading lowercase run before the first capital
	// in the original (GetUser -> get), or the whole name.
	end := len(method)
	for i := 1; i < len(method); i++ {
		if method[i] >= 'A' && method[i] <= 'Z' {
			end = i
			break
		}
	}
	return lower[:end]
}

// ClassifyGRPCMethod reports read/write/unknown for a full method name.
func ClassifyGRPCMethod(full string) GRPCMethodKind {
	_, method := GRPCMethodName(full)
	if method == "" {
		return GRPCUnknown
	}
	verb := grpcVerb(method)
	for _, v := range grpcWriteVerbs {
		if verb == v {
			return GRPCWrite
		}
	}
	for _, v := range grpcReadVerbs {
		if verb == v {
			return GRPCRead
		}
	}
	return GRPCUnknown
}

// AnalyzeGRPC scores one gRPC call by service/method name only. The
// request payload is never inspected or recorded.
func AnalyzeGRPC(fullMethod string) Result {
	service, method := GRPCMethodName(fullMethod)
	var findings []Finding
	add := func(rule string, points int, detail string) {
		findings = append(findings, Finding{Rule: rule, Points: points, Detail: detail})
	}
	verb := grpcVerb(method)
	switch {
	case method == "":
		add("malformed_method", 50, "method name is not /service/Method")
	case verb == "delete" || verb == "remove" || verb == "drop" || verb == "purge" || verb == "destroy":
		add("delete_method", 45, "deletes a resource")
	case ClassifyGRPCMethod(fullMethod) == GRPCWrite:
		add("write_method", 20, "writes a resource")
	case ClassifyGRPCMethod(fullMethod) == GRPCUnknown:
		add("unknown_method_verb", 25, "method verb is not recognized as a read")
	}
	lower := strings.ToLower(service + "/" + method)
	for _, frag := range []string{"admin", "settings", "config", "internal"} {
		if strings.Contains(lower, frag) {
			add("admin_method", 35, "targets an admin or settings service")
			break
		}
	}
	for _, frag := range []string{"key", "token", "secret", "password", "credential"} {
		if strings.Contains(lower, frag) {
			add("credential_method", 40, "targets a credential or key service")
			break
		}
	}
	for _, frag := range []string{"export", "download", "dump", "backup", "bulk"} {
		if strings.Contains(lower, frag) {
			add("bulk_export_method", 35, "targets an export or bulk operation")
			break
		}
	}
	for _, frag := range []string{"user", "customer", "account", "payment", "billing"} {
		if strings.Contains(lower, frag) {
			add("sensitive_method", 20, "targets a sensitive-data service")
			break
		}
	}
	return finish(findings)
}
