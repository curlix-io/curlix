package aiclassifier

import (
	"context"
	"errors"
	"testing"
)

// A prompt-encoding failure reports the classification as failed (ok=false),
// never as a proposal.
func TestCompleteEncodingErrorCoverage100(t *testing.T) {
	orig := marshalJSON
	marshalJSON = func(any) ([]byte, error) { return nil, errors.New("encode failed") }
	defer func() { marshalJSON = orig }()

	llm := NewLLM(LLMConfig{Endpoint: "https://llm.example/complete", Categories: []string{"email_fields"}})
	if _, failed := llm.complete(context.Background(), "prompt"); !failed {
		t.Fatal("complete must report failure when the prompt cannot be encoded")
	}
	if _, _, _, ok := llm.Classify(context.Background(), "org1:postgres:app:users", "email", []string{"a@example.com"}); ok {
		t.Fatal("Classify must not propose when encoding fails")
	}
}

// A malformed endpoint URL likewise fails the classification cleanly.
func TestCompleteBadEndpointCoverage100(t *testing.T) {
	llm := NewLLM(LLMConfig{Endpoint: "http://exa mple.invalid/complete", Categories: []string{"email_fields"}})
	if _, failed := llm.complete(context.Background(), "prompt"); !failed {
		t.Fatal("complete must report failure for a malformed endpoint URL")
	}
}
