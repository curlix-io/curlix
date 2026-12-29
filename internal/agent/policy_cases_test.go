package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Bypass-shaped inputs against the read-only AWS allowlist: case tricks,
// flag placement, verb-prefix lookalikes, and sensitive operations hiding
// behind global flags must all stay denied.
func TestValidateReadOnlyAWSCommandBypassCases(t *testing.T) {
	rejected := []string{
		"AWS ec2 describe-instances",                        // binary name is case-sensitive
		"aws EC2 TERMINATE-INSTANCES",                       // operation case does not hide a write verb
		"aws secretsmanager GET-SECRET-VALUE --secret-id x", // sensitive op, upper case
		"aws --region us-east-1 secretsmanager get-secret-value --secret-id x",
		"aws --output json sts get-session-token",
		"aws ec2 describe-instances --PROFILE admin",
		"aws ec2 describe-instances --Profile=admin",
		"aws --profile admin ec2 describe-instances", // denied flag before service
		"aws ec2 describe-instances --endpoint-url=http://169.254.169.254",
		"aws ssm get-parameters --with-decryption --names p",
		"aws ec2 describex-instances", // verb prefix without dash boundary
		"aws ec2 getter-instances",    //
		"aws ec2 listx-instances",     //
		"aws ec2 headx-object",        //
		"aws s3api put-object --bucket b --key k",
		"aws s3api delete-object --bucket b --key k",
		"aws s3 sync . s3://bucket",
		"aws s3 ls --profile admin",                  // s3 ls shortcut does not skip flag policy
		"aws ec2 describe-instances --filters 'a;b'", // metachar even inside quotes
		"aws ec2 describe-instances --filters \"a|b\"",
		"aws ec2 describe-instances > /tmp/out",
		"aws ec2 describe-instances < /tmp/in",
		"aws ec2 describe-instances ${HOME}",
		"aws ec2 describe-instances \\",
		"aws ec2 describe-instances\naws ec2 terminate-instances",
		"aws ec2 describe-instances --filters 'unbalanced",
		"aws --region",               // value flag with nothing after it
		"aws --region us-east-1",     // flags but no service
		"aws --region us-east-1 ec2", // service but no operation
		"aws ec2 --region us-east-1", // operation slot consumed by flag value
		"/usr/bin/aws ec2 describe-instances",
		"aws.exe ec2 describe-instances",
	}
	for _, c := range rejected {
		if ok, reason := ValidateReadOnlyAWSCommand(c); ok {
			t.Errorf("expected reject: %q (reason %q)", c, reason)
		}
	}
}

func TestValidateReadOnlyAWSCommandAllowCases(t *testing.T) {
	allowed := []string{
		"aws --region=us-east-1 ec2 describe-instances",
		"aws --output json --region us-east-1 rds describe-db-instances",
		"aws ec2 describe", // bare read verb
		"aws dynamodb get-item --table-name t",
		"aws s3api head-object --bucket b --key k",
		"aws s3api list-objects-v2 --bucket b",
		"aws s3 ls s3://bucket/prefix",
		"aws logs filter-log-events --log-group-name g", // not a read verb: must NOT be here
	}
	// The last entry documents the conservative boundary separately below;
	// remove it from the allow list before asserting.
	allowed = allowed[:len(allowed)-1]
	for _, c := range allowed {
		if ok, reason := ValidateReadOnlyAWSCommand(c); !ok {
			t.Errorf("expected allow: %q -> %s", c, reason)
		}
	}
	if ok, _ := ValidateReadOnlyAWSCommand("aws logs filter-log-events --log-group-name g"); ok {
		t.Error("filter-log-events is not on the read-verb allowlist and must stay denied")
	}
}

func TestValidateReadOnlyAWSCommandLengthBoundary(t *testing.T) {
	base := "aws ec2 describe-instances --instance-ids "
	pad := MaxCommandLen - len(base)
	if pad <= 0 {
		t.Fatal("base command already exceeds limit")
	}
	atLimit := base + strings.Repeat("i", pad)
	if ok, reason := ValidateReadOnlyAWSCommand(atLimit); !ok {
		t.Fatalf("command at exactly %d chars must be allowed: %s", MaxCommandLen, reason)
	}
	if ok, _ := ValidateReadOnlyAWSCommand(atLimit + "i"); ok {
		t.Fatal("command one char over the limit must be rejected")
	}
	// Surrounding whitespace is trimmed before the length check.
	if ok, reason := ValidateReadOnlyAWSCommand("  " + atLimit + "  "); !ok {
		t.Fatalf("trimmed at-limit command must be allowed: %s", reason)
	}
}

func TestSplitCommandCases(t *testing.T) {
	toks, err := SplitCommand(`aws ec2 describe-instances --filters "Name=tag:env,Values=prod staging" --max-results 5`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"aws", "ec2", "describe-instances", "--filters", "Name=tag:env,Values=prod staging", "--max-results", "5"}
	if len(toks) != len(want) {
		t.Fatalf("got %v want %v", toks, want)
	}
	for i := range want {
		if toks[i] != want[i] {
			t.Fatalf("token %d = %q want %q", i, toks[i], want[i])
		}
	}
	if toks, err := SplitCommand("   "); err != nil || len(toks) != 0 {
		t.Fatalf("blank command: toks=%v err=%v", toks, err)
	}
	if _, err := SplitCommand(`aws ec2 "unbalanced`); err == nil {
		t.Fatal("unbalanced quote must error")
	}
	// Adjacent quoted/unquoted fragments form one token.
	toks, err = SplitCommand(`aws ec2 describe-instances --filters Name='tag:env'`)
	if err != nil || len(toks) != 5 || toks[4] != "Name=tag:env" {
		t.Fatalf("adjacent fragments: toks=%v err=%v", toks, err)
	}
}

func TestDispatchResultPreservationCases(t *testing.T) {
	r := NewRegistry()
	// Handler-reported failure (ok=false) is preserved, not overwritten to true.
	r.Register("failer", func(context.Context, map[string]any) (Result, error) {
		return Result{"ok": false, "error": "tool-level failure"}, nil
	})
	res := r.Dispatch(context.Background(), ToolCall{Name: "failer"})
	if res["ok"] != false || res["tool"] != "failer" || res["error"] != "tool-level failure" {
		t.Fatalf("handler failure not preserved: %v", res)
	}
	// Nil result gets defaults.
	r.Register("niler", func(context.Context, map[string]any) (Result, error) { return nil, nil })
	res = r.Dispatch(context.Background(), ToolCall{Name: "niler"})
	if res["ok"] != true || res["tool"] != "niler" {
		t.Fatalf("nil result defaults: %v", res)
	}
	// Re-registering replaces the handler.
	r.Register("niler", func(context.Context, map[string]any) (Result, error) {
		return Result{"ok": false, "error": "replaced"}, nil
	})
	res = r.Dispatch(context.Background(), ToolCall{Name: "niler"})
	if res["error"] != "replaced" {
		t.Fatalf("re-registration did not replace handler: %v", res)
	}
	// Handler error becomes a structured result naming the tool.
	r.Register("boom", func(context.Context, map[string]any) (Result, error) {
		return nil, errors.New("kaboom")
	})
	res = r.Dispatch(context.Background(), ToolCall{Name: "boom"})
	if res["ok"] != false || res["tool"] != "boom" || res["error"] != "kaboom" {
		t.Fatalf("handler error result: %v", res)
	}
	// Empty-name dispatch is an unknown tool, not a panic.
	res = r.Dispatch(context.Background(), ToolCall{Name: ""})
	if res["ok"] != false {
		t.Fatalf("empty tool name must fail: %v", res)
	}
	if r.Has("") || r.Has("never-registered") {
		t.Fatal("Has must be false for empty/unknown names")
	}
	names := r.Names()
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Fatalf("Names not sorted/unique: %v", names)
		}
	}
}

func TestEnvelopeDecodeDenialCases(t *testing.T) {
	// Round trip with nil arguments.
	encoded, err := EncodeToolRequest("aws_read", nil)
	if err != nil {
		t.Fatal(err)
	}
	call, ok := DecodeToolRequest(encoded)
	if !ok || call.Name != "aws_read" || call.Arguments == nil || len(call.Arguments) != 0 {
		t.Fatalf("round trip: %+v ok=%v", call, ok)
	}
	denied := []string{
		"",
		"please run the tool", // natural-language goal
		`{"__curlix_agent_mcp_tool__":2,"name":"aws_read","arguments":{}}`,   // future version
		`{"__curlix_agent_mcp_tool__":0,"name":"aws_read","arguments":{}}`,   // version zero
		`{"__curlix_agent_mcp_tool__":"1","name":"aws_read","arguments":{}}`, // version not a number
		`{"__curlix_agent_mcp_tool__":1,"name":"","arguments":{}}`,
		`{"__curlix_agent_mcp_tool__":1,"name":"   ","arguments":{}}`,
		`{"__curlix_agent_mcp_tool__":1,"arguments":{}}`,   // missing name
		`{"name":"aws_read","arguments":{}}`,               // missing sentinel
		`{"__curlix_agent_mcp_tool__":1,"name":"aws_read"`, // truncated JSON
		`[{"__curlix_agent_mcp_tool__":1,"name":"aws_read"}]`,
		`prefix {"__curlix_agent_mcp_tool__":1,"name":"aws_read","arguments":{}}`,
	}
	for _, goal := range denied {
		if call, ok := DecodeToolRequest(goal); ok {
			t.Errorf("DecodeToolRequest(%q) = %+v, want denial", goal, call)
		}
	}
	// Non-map arguments degrade to an empty map; the call itself is valid.
	call, ok = DecodeToolRequest(`{"__curlix_agent_mcp_tool__":1,"name":" aws_read ","arguments":"oops"}`)
	if !ok || call.Name != "aws_read" || len(call.Arguments) != 0 {
		t.Fatalf("non-map arguments: %+v ok=%v", call, ok)
	}
	// Arguments survive verbatim, including nested shapes.
	call, ok = DecodeToolRequest(`{"__curlix_agent_mcp_tool__":1,"name":"aws_read","arguments":{"command":"aws s3 ls","limit":3}}`)
	if !ok || call.Arguments["command"] != "aws s3 ls" || call.Arguments["limit"] != float64(3) {
		t.Fatalf("arguments not preserved: %+v ok=%v", call, ok)
	}
}
