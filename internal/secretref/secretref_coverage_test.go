package secretref

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
)

type fakeSSM struct {
	out *ssm.GetParameterOutput
	err error
}

func (f fakeSSM) GetParameter(context.Context, *ssm.GetParameterInput, ...func(*ssm.Options)) (*ssm.GetParameterOutput, error) {
	return f.out, f.err
}

type fakeSM struct {
	out *secretsmanager.GetSecretValueOutput
	err error
}

func (f fakeSM) GetSecretValue(context.Context, *secretsmanager.GetSecretValueInput, ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	return f.out, f.err
}

func TestResolveAWSPaths(t *testing.T) {
	oldLoad, oldSSM, oldSM := loadAWSConfig, newSSMClient, newSMClient
	defer func() { loadAWSConfig, newSSMClient, newSMClient = oldLoad, oldSSM, oldSM }()
	loadAWSConfig = func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
		return aws.Config{}, nil
	}
	val := " ssm-value "
	newSSMClient = func(aws.Config) ssmAPI {
		return fakeSSM{out: &ssm.GetParameterOutput{Parameter: &ssmtypes.Parameter{Value: &val}}}
	}
	if v, err := resolveSSMParameter(context.Background(), "/a/b"); err != nil || v != "ssm-value" {
		t.Fatalf("ssm = %q %v", v, err)
	}
	newSSMClient = func(aws.Config) ssmAPI { return fakeSSM{err: errors.New("boom")} }
	if _, err := resolveSSMParameter(context.Background(), "/a/b"); err == nil {
		t.Fatal("ssm error accepted")
	}
	newSSMClient = func(aws.Config) ssmAPI { return fakeSSM{out: &ssm.GetParameterOutput{}} }
	if _, err := resolveSSMParameter(context.Background(), "/a/b"); err == nil {
		t.Fatal("ssm empty accepted")
	}
	secret := `{"api_key":"sm-value"}`
	newSMClient = func(aws.Config) smAPI {
		return fakeSM{out: &secretsmanager.GetSecretValueOutput{SecretString: &secret}}
	}
	if v, err := resolveSecretsManagerSecret(context.Background(), "name#api_key"); err != nil || v != "sm-value" {
		t.Fatalf("sm = %q %v", v, err)
	}
	newSMClient = func(aws.Config) smAPI {
		return fakeSM{out: &secretsmanager.GetSecretValueOutput{SecretBinary: []byte("bin-value")}}
	}
	if v, err := resolveSecretsManagerSecret(context.Background(), "name"); err != nil || v != "bin-value" {
		t.Fatalf("sm binary = %q %v", v, err)
	}
	newSMClient = func(aws.Config) smAPI { return fakeSM{err: errors.New("boom")} }
	if _, err := resolveSecretsManagerSecret(context.Background(), "name"); err == nil {
		t.Fatal("sm error accepted")
	}
	loadAWSConfig = func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
		return aws.Config{}, errors.New("no creds")
	}
	if _, err := resolveSSMParameter(context.Background(), "/a/b"); err == nil {
		t.Fatal("ssm config error accepted")
	}
	if _, err := resolveSecretsManagerSecret(context.Background(), "name"); err == nil {
		t.Fatal("sm config error accepted")
	}
}

func TestResolveEnvFileVaultBranches(t *testing.T) {
	t.Setenv("CURLIX_TEST_SECRET_X", " env-value ")
	if v, err := Resolve(context.Background(), "env", "CURLIX_TEST_SECRET_X"); err != nil || v != "env-value" {
		t.Fatalf("env = %q %v", v, err)
	}
	if _, err := Resolve(context.Background(), "env", "CURLIX_TEST_SECRET_MISSING_X"); err == nil {
		t.Fatal("missing env accepted")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	if err := os.WriteFile(path, []byte("file-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := Resolve(context.Background(), "file", path); err != nil || v != "file-value" {
		t.Fatalf("file = %q %v", v, err)
	}
	if _, err := Resolve(context.Background(), "file", filepath.Join(dir, "nope")); err == nil {
		t.Fatal("missing file accepted")
	}
	empty := filepath.Join(dir, "empty")
	_ = os.WriteFile(empty, []byte(" \n"), 0o600)
	if _, err := Resolve(context.Background(), "file", empty); err == nil {
		t.Fatal("empty file accepted")
	}
	if _, err := Resolve(context.Background(), "bogus", "x"); err == nil {
		t.Fatal("bogus kind accepted")
	}
	for kind, ref := range map[string]string{
		"ssm": "relative", "secretsManager": "bad name!", "vault": "a/../b",
		"env": "1BAD", "file": "relative",
	} {
		if err := Validate(kind, ref); err == nil {
			t.Fatalf("Validate(%s,%s) accepted", kind, ref)
		}
	}
	if err := Validate("secretsManager", "arn:aws:secretsmanager:us-west-2:123456789012:secret:x"); err != nil {
		t.Fatal(err)
	}
	if err := Validate("secretsManager", "arn:aws:ssm:us-west-2:123456789012:parameter/x"); err == nil {
		t.Fatal("wrong ARN accepted")
	}
	// Vault branches.
	t.Setenv("VAULT_ADDR", "")
	if _, err := resolveVaultSecret(context.Background(), "secret/x#k"); err == nil {
		t.Fatal("vault no addr accepted")
	}
	t.Setenv("VAULT_ADDR", "http://vault.example.com")
	if _, err := resolveVaultSecret(context.Background(), "secret/x#k"); err == nil {
		t.Fatal("vault http non-loopback accepted")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/secret/data/ok":
			fmt.Fprint(w, `{"data":{"value":"kv1-value"}}`)
		case "/v1/secret/data/bad":
			fmt.Fprint(w, `not json`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	t.Setenv("VAULT_ADDR", srv.URL)
	t.Setenv("VAULT_TOKEN", "tok")
	if v, err := resolveVaultSecret(context.Background(), "secret/data/ok"); err != nil || v != "kv1-value" {
		t.Fatalf("vault kv1 = %q %v", v, err)
	}
	if _, err := resolveVaultSecret(context.Background(), "secret/data/ok#missing"); err == nil {
		t.Fatal("vault missing key accepted")
	}
	if _, err := resolveVaultSecret(context.Background(), "secret/data/bad#k"); err == nil {
		t.Fatal("vault bad json accepted")
	}
	if _, err := resolveVaultSecret(context.Background(), "secret/data/nope#k"); err == nil {
		t.Fatal("vault 404 accepted")
	}
}
