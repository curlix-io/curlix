package spire

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func makeJWTCases(exp int64) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":"spiffe://example/agent","exp":%d}`, exp)))
	return header + "." + payload + ".signature"
}

func TestLoadSVIDFileCases(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// Unconfigured path.
	if _, err := NewSVIDLoader("").LoadSVID(ctx); err == nil {
		t.Fatal("empty socket path must error")
	}
	if NewSVIDLoader("").IsAvailable() {
		t.Fatal("empty socket path must not be available")
	}
	// Missing file.
	missing := filepath.Join(dir, "missing.jwt")
	if _, err := NewSVIDLoader(missing).LoadSVID(ctx); err == nil {
		t.Fatal("missing SVID file must error")
	}
	if NewSVIDLoader(missing).IsAvailable() {
		t.Fatal("missing SVID file must not be available")
	}
	// Directory is not a regular file.
	if NewSVIDLoader(dir).IsAvailable() {
		t.Fatal("directory must not report available")
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Empty / whitespace-only file.
	if _, err := NewSVIDLoader(write("empty.jwt", "  \n")).LoadSVID(ctx); err == nil {
		t.Fatal("empty SVID file must error")
	}
	// Not a JWT.
	if _, err := NewSVIDLoader(write("bad.jwt", "hello world")).LoadSVID(ctx); err == nil {
		t.Fatal("non-JWT SVID must error")
	}
	// JWT shape but undecodable payload.
	if _, err := NewSVIDLoader(write("badpayload.jwt", "header.!!!.sig")).LoadSVID(ctx); err == nil {
		t.Fatal("undecodable payload must error")
	}
	// Expired SVID is rejected at load, not handed to callers.
	expired := write("expired.jwt", makeJWTCases(time.Now().Unix()-3600))
	if _, err := NewSVIDLoader(expired).LoadSVID(ctx); err == nil {
		t.Fatal("expired SVID must error")
	}
	// Fresh SVID loads verbatim.
	want := makeJWTCases(time.Now().Unix() + 3600)
	fresh := write("fresh.jwt", want)
	loader := NewSVIDLoader(fresh)
	if !loader.IsAvailable() {
		t.Fatal("fresh SVID file must be available")
	}
	svid, err := loader.LoadSVID(ctx)
	if err != nil || svid != want {
		t.Fatalf("fresh SVID load: %q err=%v", svid, err)
	}
}

func TestCheckExpirationSkewBoundary(t *testing.T) {
	now := time.Now().Unix()
	if err := CheckExpiration(now + 3600); err != nil {
		t.Fatalf("future expiry: %v", err)
	}
	// Within the skew window: still accepted (clock drift tolerance).
	if err := CheckExpiration(now - int64(ExpirationSkew.Seconds()) + 5); err != nil {
		t.Fatalf("expiry within skew must pass: %v", err)
	}
	// Beyond skew: rejected.
	if err := CheckExpiration(now - int64(ExpirationSkew.Seconds()) - 60); err == nil {
		t.Fatal("expiry beyond skew must fail")
	}
	if err := CheckExpiration(0); err == nil {
		t.Fatal("zero expiry must fail")
	}
}

func TestDecodeJWTClaimsCases(t *testing.T) {
	claims, err := decodeJWTClaims(base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"spiffe://example/agent","exp":123}`)))
	if err != nil || claims["sub"] != "spiffe://example/agent" {
		t.Fatalf("claims=%v err=%v", claims, err)
	}
	if _, err := decodeJWTClaims("!!!"); err == nil {
		t.Fatal("invalid base64 payload must error")
	}
	if _, err := decodeJWTClaims(base64.RawURLEncoding.EncodeToString([]byte(`[1,2,3]`))); err == nil {
		t.Fatal("non-object payload must error")
	}
	if parts := splitJWT("a.b.c"); len(parts) != 3 {
		t.Fatalf("splitJWT valid: %v", parts)
	}
	if parts := splitJWT(""); len(parts) != 0 {
		t.Fatalf("splitJWT empty: %v", parts)
	}
}
