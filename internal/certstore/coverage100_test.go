package certstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A directory squatting on the target filename makes the write fail, which is
// how Save's per-file error returns are exercised without permissions games
// (tests may run as root, where chmod-based failures do not fail).
func TestDiskStoreSaveWriteErrorsCoverage100(t *testing.T) {
	material := &Material{
		CABundlePEM:   []byte("ca"),
		ClientCertPEM: []byte("cert"),
		ClientKeyPEM:  []byte("key"),
	}
	for _, blocker := range []string{"ca.pem", "client.crt"} {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, blocker), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := NewDiskStore(dir).Save(context.Background(), material); err == nil {
			t.Fatalf("Save with %s blocked by a directory: expected error", blocker)
		}
	}
}

// When the ambient AWS configuration cannot load, FromEnv degrades to the
// disk-only store instead of failing enrollment outright.
func TestFromEnvBadAWSConfigFallsBackToDiskCoverage100(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_PROFILE", "definitely-not-a-real-profile-xyz")
	t.Setenv("AWS_SDK_LOAD_CONFIG", "1")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))

	store := FromEnv(dir, "arn:aws:secretsmanager:us-west-2:123456789012:secret:identity")
	if _, ok := store.(diskStore); !ok {
		t.Fatalf("FromEnv with unloadable AWS config = %T, want diskStore", store)
	}
	// The fallback store is fully usable.
	material := &Material{ClientCertPEM: []byte("cert"), ClientKeyPEM: []byte("key")}
	if err := store.Save(context.Background(), material); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load(context.Background())
	if err != nil || loaded == nil || string(loaded.ClientCertPEM) != "cert" {
		t.Fatalf("fallback Load = %+v, %v", loaded, err)
	}
}

// Save propagates a material-encoding failure instead of writing a partial
// secret value.
func TestSecretsManagerSaveEncodingErrorCoverage100(t *testing.T) {
	orig := marshalJSON
	marshalJSON = func(any) ([]byte, error) { return nil, errors.New("encode failed") }
	defer func() { marshalJSON = orig }()

	client := &fakeSecretsManagerClient{}
	store := NewSecretsManagerStore(client, "secret-id")
	err := store.Save(context.Background(), &Material{ClientCertPEM: []byte("cert"), ClientKeyPEM: []byte("key")})
	if err == nil || err.Error() != "encode failed" {
		t.Fatalf("Save error = %v, want the encoding error", err)
	}
	if client.putCall != nil {
		t.Fatal("Save must not call PutSecretValue when encoding fails")
	}
}
