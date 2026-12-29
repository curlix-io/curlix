//go:build ignore

// Test fixture plugin: behavior is selected by keywords in the input
// text so one compiled module covers allow/hold/block/mask/failure
// paths.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

type input struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

func main() {
	raw, _ := io.ReadAll(os.Stdin)
	var in input
	if err := json.Unmarshal(raw, &in); err != nil {
		os.Exit(2)
	}
	switch {
	case strings.Contains(in.Text, "EXIT0"):
		fmt.Println(`{"decision":"allow"}`)
		os.Exit(0)
	case strings.Contains(in.Text, "EXIT3"):
		fmt.Fprintln(os.Stderr, "fixture failure")
		os.Exit(3)
	case strings.Contains(in.Text, "BADJSON"):
		fmt.Println("not json")
	case strings.Contains(in.Text, "BADDECISION"):
		fmt.Println(`{"decision":"maybe"}`)
	case strings.Contains(in.Text, "UNKNOWNFIELD"):
		fmt.Println(`{"decision":"allow","surprise":true}`)
	case strings.Contains(in.Text, "BIGOUT"):
		fmt.Println(`{"decision":"allow","reason":"` + strings.Repeat("x", 200000) + `"}`)
	case strings.Contains(in.Text, "LOOP"):
		for {
		}
	case strings.Contains(in.Text, "ALLOC"):
		// Grow memory well past a small page cap.
		blocks := make([][]byte, 0)
		for i := 0; i < 4096; i++ {
			blocks = append(blocks, make([]byte, 1<<20))
		}
		fmt.Println(`{"decision":"allow"}`)
		_ = blocks
	case in.Kind == "mask":
		out, _ := json.Marshal(map[string]string{"text": strings.ToUpper(in.Text)})
		fmt.Println(string(out))
	case strings.Contains(in.Text, "BLOCKME"):
		fmt.Println(`{"decision":"block","reason":"fixture block"}`)
	case strings.Contains(in.Text, "HOLDME"):
		fmt.Println(`{"decision":"hold","reason":"fixture hold"}`)
	default:
		fmt.Println(`{"decision":"allow"}`)
	}
}
