package scram

import (
	"errors"
	"strings"
	"testing"
)

func TestNewClientConversationEntropyFailure(t *testing.T) {
	orig := randRead
	randRead = func([]byte) (int, error) { return 0, errors.New("entropy unavailable") }
	t.Cleanup(func() { randRead = orig })
	if _, err := NewClientConversation(SHA256, "", "pw"); err == nil || !strings.Contains(err.Error(), "entropy unavailable") {
		t.Fatalf("err = %v, want entropy failure", err)
	}
	if _, err := randomNonce(); err == nil {
		t.Fatal("randomNonce should propagate the entropy failure")
	}
}

func TestStep2RejectsUndecodableSalt(t *testing.T) {
	c, err := NewClientConversation(SHA256, "user", "pw")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.ClientFirstMessage()
	serverFirst := "r=" + c.clientNonce + "serverpart,s=!!!not-base64!!!,i=4096"
	if _, err := c.Step2(serverFirst); err == nil || !strings.Contains(err.Error(), "bad salt") {
		t.Fatalf("err = %v, want bad salt", err)
	}
}

func TestStep3RejectsUndecodableSignature(t *testing.T) {
	c, err := NewClientConversation(SHA256, "user", "pw")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Step3("v=!!!not-base64!!!"); err == nil || !strings.Contains(err.Error(), "bad server signature") {
		t.Fatalf("err = %v, want bad server signature", err)
	}
}
