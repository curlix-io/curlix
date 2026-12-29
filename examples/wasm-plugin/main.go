//go:build ignore

// Example Curlix WASM plugin. Build it with:
//
//	GOOS=wasip1 GOARCH=wasm go build -o safetyRule.wasm main.go
//
// The agent writes one JSON input document to stdin and reads one
// JSON output document from stdout (see docs/ssh-rdp-wasm.md). This
// example blocks recursive deletes, holds privilege escalation, and
// masks email addresses on the mask hook.
package main

import (
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"
)

type input struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

type output struct {
	Decision string `json:"decision,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Text     string `json:"text,omitempty"`
}

var emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)

func main() {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(1)
	}
	var in input
	if err := json.Unmarshal(raw, &in); err != nil {
		os.Exit(1)
	}
	out := output{Decision: "allow"}
	text := strings.ToLower(in.Text)
	switch {
	case in.Kind == "mask":
		out = output{Text: emailRe.ReplaceAllString(in.Text, "***@***")}
	case strings.Contains(text, "rm -rf") || strings.Contains(text, "drop table"):
		out = output{Decision: "block", Reason: "destructive operation"}
	case strings.Contains(text, "sudo"):
		out = output{Decision: "hold", Reason: "privilege escalation needs approval"}
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}
