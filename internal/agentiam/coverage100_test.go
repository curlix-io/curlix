package agentiam

import (
	"context"
	"errors"
	"testing"
)

// A request-body encoding failure aborts before any HTTP call is attempted.
func TestEnrollTokenViaIAMEncodingErrorCoverage100(t *testing.T) {
	setStaticAWSCreds(t)
	orig := marshalJSON
	marshalJSON = func(any) ([]byte, error) { return nil, errors.New("encode failed") }
	defer func() { marshalJSON = orig }()

	_, err := EnrollTokenViaIAM(context.Background(), IamEnrollConfig{
		BaseURL:  "https://control-plane.example",
		Path:     "/enroll-token-iam",
		TenantID: "org-1",
		AgentID:  "agent-a",
	})
	if err == nil || err.Error() != "encode failed" {
		t.Fatalf("error = %v, want the encoding error", err)
	}
}

// A malformed control-plane URL is reported as a request-construction error,
// not sent anywhere.
func TestEnrollTokenViaIAMBadURLCoverage100(t *testing.T) {
	setStaticAWSCreds(t)
	_, err := EnrollTokenViaIAM(context.Background(), IamEnrollConfig{
		BaseURL:  "http://exa mple.invalid",
		Path:     "/enroll-token-iam",
		TenantID: "org-1",
		AgentID:  "agent-a",
	})
	if err == nil {
		t.Fatal("expected an error for a malformed base URL")
	}
}
