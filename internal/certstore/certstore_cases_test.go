package certstore

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDiskStorePartialMaterialLoadsAsAbsent(t *testing.T) {
	ctx := context.Background()
	cases := map[string]map[string]string{
		"nothing":    {},
		"cert only":  {"client.crt": "CERT"},
		"key only":   {"client.key": "KEY"},
		"ca only":    {"ca.pem": "CA"},
		"empty cert": {"client.crt": "", "client.key": "KEY"},
		"empty key":  {"client.crt": "CERT", "client.key": ""},
	}
	for name, files := range cases {
		dir := t.TempDir()
		for fn, content := range files {
			if err := os.WriteFile(filepath.Join(dir, fn), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		m, err := NewDiskStore(dir).Load(ctx)
		if err != nil || m != nil {
			t.Errorf("%s: Load = (%+v,%v), want (nil,nil) so caller re-enrolls", name, m, err)
		}
	}
	// Cert+key without CA still loads (CA bundle is optional on disk).
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "client.crt"), []byte("CERT"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "client.key"), []byte("KEY"), 0o600)
	m, err := NewDiskStore(dir).Load(ctx)
	if err != nil || m == nil || string(m.ClientCertPEM) != "CERT" || len(m.CABundlePEM) != 0 {
		t.Fatalf("cert+key without CA: %+v err=%v", m, err)
	}
	// Nonexistent directory loads as absent, not an error.
	m, err = NewDiskStore(filepath.Join(dir, "does-not-exist")).Load(ctx)
	if err != nil || m != nil {
		t.Fatalf("missing dir: (%+v,%v)", m, err)
	}
}

func TestDiskStoreSavePermissionsAndOverwrite(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "nested", "identity")
	store := NewDiskStore(dir)
	mat := &Material{CABundlePEM: []byte("CA"), ClientCertPEM: []byte("CERT"), ClientKeyPEM: []byte("KEY")}
	if err := store.Save(ctx, mat); err != nil {
		t.Fatal(err)
	}
	keyInfo, err := os.Stat(filepath.Join(dir, "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := keyInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("private key file perm %o, want 600", perm)
	}
	// Overwrite replaces all three files (renewal path).
	mat2 := &Material{CABundlePEM: []byte("CA2"), ClientCertPEM: []byte("CERT2"), ClientKeyPEM: []byte("KEY2")}
	if err := store.Save(ctx, mat2); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load(ctx)
	if err != nil || string(loaded.ClientCertPEM) != "CERT2" || string(loaded.ClientKeyPEM) != "KEY2" || string(loaded.CABundlePEM) != "CA2" {
		t.Fatalf("overwrite round trip: %+v err=%v", loaded, err)
	}
	// Saving where a path component is a regular file errors, not panics.
	filePath := filepath.Join(t.TempDir(), "a-file")
	_ = os.WriteFile(filePath, []byte("x"), 0o600)
	if err := NewDiskStore(filepath.Join(filePath, "sub")).Save(ctx, mat); err == nil {
		t.Fatal("Save under a regular file must error")
	}
}

type caseStore struct {
	loaded  *Material
	loadErr error
	saveErr error
	saves   int
}

func (s *caseStore) Load(context.Context) (*Material, error) { return s.loaded, s.loadErr }
func (s *caseStore) Save(context.Context, *Material) error {
	s.saves++
	return s.saveErr
}

func TestLayeredStoreCases(t *testing.T) {
	ctx := context.Background()
	empty := NewLayered()
	if m, err := empty.Load(ctx); m != nil || err != nil {
		t.Fatalf("no stores Load = (%+v,%v)", m, err)
	}
	if err := empty.Save(ctx, &Material{}); err != nil {
		t.Fatalf("no stores Save: %v", err)
	}
	hit := &Material{ClientCertPEM: []byte("CERT")}
	// First store empty, second hits.
	m, err := NewLayered(&caseStore{}, &caseStore{loaded: hit}).Load(ctx)
	if err != nil || m != hit {
		t.Fatalf("fallthrough to second store: (%+v,%v)", m, err)
	}
	// Error in a later store propagates (does not masquerade as absent).
	boom := errors.New("remote down")
	if _, err := NewLayered(&caseStore{}, &caseStore{loadErr: boom}).Load(ctx); !errors.Is(err, boom) {
		t.Fatalf("later store error: %v", err)
	}
	// Save writes through to every store; a failure stops later writes.
	first, second := &caseStore{}, &caseStore{}
	if err := NewLayered(first, second).Save(ctx, hit); err != nil || first.saves != 1 || second.saves != 1 {
		t.Fatalf("write-through: err=%v saves=%d/%d", err, first.saves, second.saves)
	}
	first, second = &caseStore{saveErr: boom}, &caseStore{}
	if err := NewLayered(first, second).Save(ctx, hit); !errors.Is(err, boom) || second.saves != 0 {
		t.Fatalf("save failure must stop write-through: err=%v second saves=%d", err, second.saves)
	}
}

func TestMaterialJSONRoundTripCases(t *testing.T) {
	orig := Material{
		CABundlePEM: []byte("CA"), ClientCertPEM: []byte("CERT"), ClientKeyPEM: []byte("KEY"),
		SVID: "header.payload.sig", ExpiresAt: 1893456000,
	}
	raw, err := orig.toJSON()
	if err != nil {
		t.Fatal(err)
	}
	back, err := fromJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if string(back.ClientKeyPEM) != "KEY" || back.SVID != orig.SVID || back.ExpiresAt != orig.ExpiresAt {
		t.Fatalf("round trip lost fields: %+v", back)
	}
	if _, err := fromJSON([]byte("{not json")); err == nil {
		t.Fatal("malformed JSON must error")
	}
	empty, err := fromJSON([]byte(`{}`))
	if err != nil || empty == nil || len(empty.ClientCertPEM) != 0 {
		t.Fatalf("empty object: %+v err=%v", empty, err)
	}
}

func makeSVIDCases(exp int64) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":"spiffe://example/agent","exp":%d}`, exp)))
	return header + "." + payload + ".signature"
}

func TestSVIDStoreFallbackCases(t *testing.T) {
	ctx := context.Background()
	fallbackMat := &Material{ClientCertPEM: []byte("fallback-cert"), ClientKeyPEM: []byte("fallback-key")}

	// Nil loader + nil fallback: absent, not an error.
	m, err := NewSVIDStore(nil, nil).Load(ctx)
	if m != nil || err != nil {
		t.Fatalf("nil/nil Load = (%+v,%v)", m, err)
	}
	// Nil loader uses fallback immediately.
	m, err = NewSVIDStore(nil, &caseStore{loaded: fallbackMat}).Load(ctx)
	if err != nil || m != fallbackMat {
		t.Fatalf("nil loader fallback: (%+v,%v)", m, err)
	}
	// Expired SVID falls back instead of being presented.
	expired := &mockSVIDLoader{available: true, svid: makeSVIDCases(time.Now().Unix() - 3600)}
	m, err = NewSVIDStore(expired, &caseStore{loaded: fallbackMat}).Load(ctx)
	if err != nil || m != fallbackMat {
		t.Fatalf("expired SVID must fall back: (%+v,%v)", m, err)
	}
	// Malformed SVID falls back.
	malformed := &mockSVIDLoader{available: true, svid: "not-a-jwt"}
	m, err = NewSVIDStore(malformed, &caseStore{loaded: fallbackMat}).Load(ctx)
	if err != nil || m != fallbackMat {
		t.Fatalf("malformed SVID must fall back: (%+v,%v)", m, err)
	}
	// Loader error with no fallback: absent, not an error (caller enrolls).
	failing := &mockSVIDLoader{available: false, err: "socket gone"}
	m, err = NewSVIDStore(failing, nil).Load(ctx)
	if m != nil || err != nil {
		t.Fatalf("loader error no fallback: (%+v,%v)", m, err)
	}
	// Fresh SVID wins over fallback and carries its expiry.
	exp := time.Now().Unix() + 3600
	fresh := &mockSVIDLoader{available: true, svid: makeSVIDCases(exp)}
	m, err = NewSVIDStore(fresh, &caseStore{loaded: fallbackMat}).Load(ctx)
	if err != nil || m == nil || m.SVID == "" || m.ExpiresAt != exp {
		t.Fatalf("fresh SVID: %+v err=%v", m, err)
	}
}

func TestSVIDStoreSaveCases(t *testing.T) {
	ctx := context.Background()
	fallback := &caseStore{}
	store := NewSVIDStore(nil, fallback)
	// SVID material is never persisted to the fallback store.
	if err := store.Save(ctx, &Material{SVID: "a.b.c", ExpiresAt: 1}); err != nil || fallback.saves != 0 {
		t.Fatalf("SVID save: err=%v fallback saves=%d", err, fallback.saves)
	}
	// Cert material persists to fallback.
	if err := store.Save(ctx, &Material{ClientCertPEM: []byte("CERT")}); err != nil || fallback.saves != 1 {
		t.Fatalf("cert save: err=%v fallback saves=%d", err, fallback.saves)
	}
	// No fallback: both shapes are no-ops, not errors.
	bare := NewSVIDStore(nil, nil)
	if err := bare.Save(ctx, &Material{ClientCertPEM: []byte("CERT")}); err != nil {
		t.Fatalf("bare cert save: %v", err)
	}
	if err := bare.Save(ctx, &Material{SVID: "a.b.c"}); err != nil {
		t.Fatalf("bare SVID save: %v", err)
	}
}

func TestParseSVIDExpirationCases(t *testing.T) {
	if exp, err := parseSVIDExpiration(makeSVIDCases(1893456000)); err != nil || exp != 1893456000 {
		t.Fatalf("valid SVID exp=%d err=%v", exp, err)
	}
	for _, bad := range []string{
		"",
		"onlyonepart",
		"two.parts",
		"four.part.jwt.here",
		"header.!!!not-base64!!!.sig",
		"header." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"x"}`)) + ".sig",    // no exp
		"header." + base64.RawURLEncoding.EncodeToString([]byte(`{"exp":"soon"}`)) + ".sig", // exp not numeric
		"header." + base64.RawURLEncoding.EncodeToString([]byte(`not json`)) + ".sig",       // payload not JSON
	} {
		if exp, err := parseSVIDExpiration(bad); err == nil {
			t.Errorf("parseSVIDExpiration(%q) = %d, want error", bad, exp)
		}
	}
}
