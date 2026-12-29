package transport

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// svidJWT builds an unsigned three-part JWT-shaped string with the given
// payload JSON. Signature content is irrelevant: loading only parses claims.
func svidJWT(payload string) string {
	enc := func(s string) string {
		return strings.TrimRight(base64.URLEncoding.EncodeToString([]byte(s)), "=")
	}
	return enc(`{"alg":"none"}`) + "." + enc(payload) + "." + enc("sig")
}

func svidClient(t *testing.T, contents string) *Client {
	t.Helper()
	path := filepath.Join(t.TempDir(), "svid.jwt")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write svid file: %v", err)
	}
	return New(Config{SpireSocketPath: path}, nil, nil)
}

func TestLoadSVIDIfAvailableValidFile(t *testing.T) {
	exp := time.Now().Add(time.Hour).Unix()
	c := svidClient(t, svidJWT(fmt.Sprintf(`{"exp":%d,"sub":"spiffe://curlix/org1/agent/c1"}`, exp)))
	mat, err := c.loadSVIDIfAvailable(context.Background())
	if err != nil || mat == nil {
		t.Fatalf("loadSVIDIfAvailable = %v %v", mat, err)
	}
	if !mat.HasSVID() || mat.IsMTLS() || mat.expiresAt != exp {
		t.Fatalf("material = %+v", mat)
	}
}

func TestLoadSVIDIfAvailableExpiredFile(t *testing.T) {
	exp := time.Now().Add(-time.Hour).Unix()
	c := svidClient(t, svidJWT(fmt.Sprintf(`{"exp":%d}`, exp)))
	if mat, err := c.loadSVIDIfAvailable(context.Background()); err == nil || mat != nil {
		t.Fatalf("expired SVID = %v %v, want nil + error", mat, err)
	}
}

func TestLoadSVIDIfAvailableMalformedFiles(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	cases := map[string]string{
		"empty":       "",
		"twoParts":    "aaa.bbb",
		"fourParts":   "a.b.c.d",
		"badBase64":   "aaa.!!!.ccc",
		"notJSON":     svidJWT("not json"),
		"noExpClaim":  svidJWT(`{"sub":"spiffe://curlix/org1"}`),
		"expAsString": svidJWT(fmt.Sprintf(`{"exp":"%d"}`, future)),
		"expAsBool":   svidJWT(`{"exp":true}`),
	}
	for name, contents := range cases {
		c := svidClient(t, contents)
		if mat, err := c.loadSVIDIfAvailable(context.Background()); err == nil || mat != nil {
			t.Errorf("%s: loadSVIDIfAvailable = %v %v, want nil + error", name, mat, err)
		}
	}
}

func TestLoadSVIDIfAvailableDirectoryPath(t *testing.T) {
	c := New(Config{SpireSocketPath: t.TempDir()}, nil, nil)
	if mat, err := c.loadSVIDIfAvailable(context.Background()); err == nil || mat != nil {
		t.Fatalf("directory path = %v %v, want nil + error", mat, err)
	}
}

func TestEnsureTLSMaterialUsesSVIDWithoutCA(t *testing.T) {
	exp := time.Now().Add(time.Hour).Unix()
	c := svidClient(t, svidJWT(fmt.Sprintf(`{"exp":%d}`, exp)))
	mat, err := c.ensureTLSMaterial(context.Background())
	if err != nil || mat == nil || !mat.HasSVID() {
		t.Fatalf("ensureTLSMaterial = %v %v", mat, err)
	}
}

func TestEnsureTLSMaterialFallsBackWhenSVIDBad(t *testing.T) {
	// Bad SVID + no CA/TLS dir configured: bearer mode (nil, nil), not an error.
	c := svidClient(t, "not-a-jwt")
	mat, err := c.ensureTLSMaterial(context.Background())
	if err != nil || mat != nil {
		t.Fatalf("ensureTLSMaterial fallback = %v %v, want nil, nil", mat, err)
	}
}

func TestEnsureTLSMaterialForceBearerSkipsSVID(t *testing.T) {
	exp := time.Now().Add(time.Hour).Unix()
	c := svidClient(t, svidJWT(fmt.Sprintf(`{"exp":%d}`, exp)))
	c.cfg.ForceBearer = true
	mat, err := c.ensureTLSMaterial(context.Background())
	if err != nil || mat != nil {
		t.Fatalf("ForceBearer ensureTLSMaterial = %v %v, want nil, nil", mat, err)
	}
}

func TestJitteredBackoffBounds(t *testing.T) {
	if got := jitteredBackoff(0); got != 0 {
		t.Fatalf("jitteredBackoff(0) = %v", got)
	}
	if got := jitteredBackoff(-time.Second); got != 0 {
		t.Fatalf("jitteredBackoff(negative) = %v", got)
	}
	if got := jitteredBackoff(time.Nanosecond); got != 0 {
		t.Fatalf("jitteredBackoff(1ns) = %v", got)
	}
	for _, d := range []time.Duration{2 * time.Nanosecond, time.Second, 30 * time.Second} {
		for i := 0; i < 50; i++ {
			got := jitteredBackoff(d)
			if got < d/2 || got > d {
				t.Fatalf("jitteredBackoff(%v) = %v, want within [%v, %v]", d, got, d/2, d)
			}
		}
	}
}

func TestExtractSVIDExpirationShapes(t *testing.T) {
	if exp, err := extractSVIDExpiration(svidJWT(`{"exp":1893456000}`)); err != nil || exp != 1893456000 {
		t.Fatalf("exp = %d %v", exp, err)
	}
	// Fractional exp truncates to whole seconds.
	if exp, err := extractSVIDExpiration(svidJWT(`{"exp":1893456000.9}`)); err != nil || exp != 1893456000 {
		t.Fatalf("fractional exp = %d %v", exp, err)
	}
	for name, tok := range map[string]string{
		"empty":        "",
		"onePart":      "aaa",
		"badPayload":   "aaa.!!!.ccc",
		"arrayPayload": svidJWT(`[1,2]`),
		"noExp":        svidJWT(`{"sub":"x"}`),
		"stringExp":    svidJWT(`{"exp":"1893456000"}`),
	} {
		if _, err := extractSVIDExpiration(tok); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestNewAppliesDefaults(t *testing.T) {
	c := New(Config{}, nil, nil)
	if c.logger == nil {
		t.Fatal("nil logger must default")
	}
	if c.cfg.MaxBackoff != 30*time.Second || c.cfg.KeepaliveTime != 20*time.Second ||
		c.cfg.KeepaliveTimeout != 10*time.Second {
		t.Fatalf("defaults = %+v", c.cfg)
	}
	if c.runs == nil {
		t.Fatal("runs map must be initialized")
	}
	custom := New(Config{MaxBackoff: time.Second, KeepaliveTime: time.Second, KeepaliveTimeout: time.Second}, nil, nil)
	if custom.cfg.MaxBackoff != time.Second {
		t.Fatal("explicit MaxBackoff must be preserved")
	}
}
