package secretref

// Secret references beyond env/file: a customer-side Sidecar/Agent may
// resolve a masking (or any) credential from the customer's own secret
// store by path only:
//
//	apiKey: {ssm: /curlix/prod/llm-key}
//	apiKey: {secretsManager: curlix/prod/llm#api_key}
//	apiKey: {vault: secret/data/curlix/llm#api_key}
//
// The path is a reference, never a value. Resolution happens only in
// this process, with the customer's own cloud identity (AWS default
// credential chain) or Vault token (VAULT_TOKEN env / ~/.vault-token,
// VAULT_ADDR env). The control plane may store and distribute the
// reference; it never receives, resolves, or logs the value. Any
// failure fails closed: no fallback to an inline or empty secret.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

var (
	ssmPathPattern    = regexp.MustCompile(`^(/[A-Za-z0-9_.\-]+)+$`)
	ssmARNPattern     = regexp.MustCompile(`^arn:aws[a-z\-]*:ssm:[a-z0-9\-]+:[0-9]{12}:parameter(/[A-Za-z0-9_.\-]+)+$`)
	secretNamePattern = regexp.MustCompile(`^[A-Za-z0-9/_+=.@\-]+$`)
	vaultPathPattern  = regexp.MustCompile(`^[A-Za-z0-9/_.\-]+$`)
	jsonKeyPattern    = regexp.MustCompile(`^[A-Za-z0-9_\-]+$`)
)

// validateStoreRef checks the reference shape only; it never resolves.
func validateStoreRef(kind, ref string) error {
	path, key, hasKey := strings.Cut(ref, "#")
	if hasKey && !jsonKeyPattern.MatchString(key) {
		return fmt.Errorf("secret reference {%s: ...#key} key must be a plain JSON key name", kind)
	}
	switch kind {
	case "ssm":
		if hasKey {
			return fmt.Errorf("secret reference {ssm: /path} takes no #key; an SSM parameter is a single value")
		}
		if !ssmPathPattern.MatchString(path) && !ssmARNPattern.MatchString(path) {
			return fmt.Errorf("secret reference {ssm: /path} must be an SSM parameter path (/curlix/prod/name) or parameter ARN")
		}
	case "secretsManager":
		if strings.HasPrefix(path, "arn:") {
			if !strings.Contains(path, ":secretsmanager:") || strings.ContainsAny(path, " \t") {
				return fmt.Errorf("secret reference {secretsManager: name} ARN must be a Secrets Manager secret ARN")
			}
		} else if !secretNamePattern.MatchString(path) {
			return fmt.Errorf("secret reference {secretsManager: name} must be a secret name or ARN, optionally #jsonKey")
		}
	case "vault":
		if strings.Contains(path, "://") || strings.Contains(path, "..") || !vaultPathPattern.MatchString(path) {
			return fmt.Errorf("secret reference {vault: secret/data/path#key} must be a Vault KV path, optionally #key")
		}
	}
	return nil
}

// Injectable for tests; production defaults resolve customer-side.
var (
	resolveSSMRef            = resolveSSMParameter
	resolveSecretsManagerRef = resolveSecretsManagerSecret
	resolveVaultRef          = resolveVaultSecret
)

// Injectable AWS seams for tests; production uses the default
// credential chain and real service clients.
var (
	loadAWSConfig = awsconfig.LoadDefaultConfig
	newSSMClient  = func(cfg aws.Config) ssmAPI { return ssm.NewFromConfig(cfg) }
	newSMClient   = func(cfg aws.Config) smAPI { return secretsmanager.NewFromConfig(cfg) }
)

type ssmAPI interface {
	GetParameter(context.Context, *ssm.GetParameterInput, ...func(*ssm.Options)) (*ssm.GetParameterOutput, error)
}

type smAPI interface {
	GetSecretValue(context.Context, *secretsmanager.GetSecretValueInput, ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
}

func awsConfig(ctx context.Context) (aws.Config, error) {
	return loadAWSConfig(ctx)
}

func resolveSSMParameter(ctx context.Context, ref string) (string, error) {
	cfg, err := awsConfig(ctx)
	if err != nil {
		return "", fmt.Errorf("load AWS config for SSM secret reference: %w", err)
	}
	withDecryption := true
	out, err := newSSMClient(cfg).GetParameter(ctx, &ssm.GetParameterInput{
		Name: &ref, WithDecryption: &withDecryption,
	})
	if err != nil {
		return "", fmt.Errorf("resolve SSM secret reference %s: %w", ref, err)
	}
	if out.Parameter == nil || out.Parameter.Value == nil || strings.TrimSpace(*out.Parameter.Value) == "" {
		return "", fmt.Errorf("SSM secret reference %s resolved to an empty value", ref)
	}
	return strings.TrimSpace(*out.Parameter.Value), nil
}

func resolveSecretsManagerSecret(ctx context.Context, ref string) (string, error) {
	name, key, _ := strings.Cut(ref, "#")
	cfg, err := awsConfig(ctx)
	if err != nil {
		return "", fmt.Errorf("load AWS config for Secrets Manager reference: %w", err)
	}
	out, err := newSMClient(cfg).GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
		SecretId: &name,
	})
	if err != nil {
		return "", fmt.Errorf("resolve Secrets Manager reference %s: %w", name, err)
	}
	raw := ""
	if out.SecretString != nil {
		raw = *out.SecretString
	} else if len(out.SecretBinary) > 0 {
		raw = string(out.SecretBinary)
	}
	return extractSecretValue(raw, key, "Secrets Manager reference "+name)
}

func extractSecretValue(raw, key, what string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("%s resolved to an empty value", what)
	}
	if key == "" {
		return strings.TrimSpace(raw), nil
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return "", fmt.Errorf("%s is not a JSON object, so #%s cannot be selected", what, key)
	}
	v, ok := obj[key].(string)
	if !ok || strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("%s has no string value at #%s", what, key)
	}
	return strings.TrimSpace(v), nil
}

func vaultToken() (string, error) {
	if t := strings.TrimSpace(os.Getenv("VAULT_TOKEN")); t != "" {
		return t, nil
	}
	home, err := os.UserHomeDir()
	if err == nil {
		if b, err := os.ReadFile(filepath.Join(home, ".vault-token")); err == nil && strings.TrimSpace(string(b)) != "" {
			return strings.TrimSpace(string(b)), nil
		}
	}
	return "", fmt.Errorf("Vault secret reference needs VAULT_TOKEN (env) or ~/.vault-token on the customer host; the token itself is never configured in YAML or the console")
}

func resolveVaultSecret(ctx context.Context, ref string) (string, error) {
	addr := strings.TrimSpace(os.Getenv("VAULT_ADDR"))
	if addr == "" {
		return "", fmt.Errorf("Vault secret reference needs VAULT_ADDR in the customer environment; the Vault address is never configured in YAML or the console")
	}
	base, err := url.Parse(addr)
	if err != nil || base.Host == "" || base.User != nil {
		return "", fmt.Errorf("VAULT_ADDR must be an https URL without credentials")
	}
	if base.Scheme != "https" {
		host := base.Hostname()
		ip := net.ParseIP(host)
		if base.Scheme != "http" || !(host == "localhost" || (ip != nil && ip.IsLoopback())) {
			return "", fmt.Errorf("VAULT_ADDR must be https (http is allowed only for a loopback Vault)")
		}
	}
	token, err := vaultToken()
	if err != nil {
		return "", err
	}
	path, key, _ := strings.Cut(ref, "#")
	reqURL := strings.TrimSuffix(addr, "/") + "/v1/" + strings.TrimPrefix(path, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return "", fmt.Errorf("build Vault request: %w", err)
	}
	req.Header.Set("X-Vault-Token", token)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return "", fmt.Errorf("resolve Vault secret reference %s: %w", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("read Vault response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("resolve Vault secret reference %s: Vault returned %s", path, resp.Status)
	}
	var payload struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", fmt.Errorf("Vault secret reference %s returned unparseable JSON", path)
	}
	data := payload.Data
	if inner, ok := data["data"].(map[string]any); ok { // KV v2
		data = inner
	}
	if key == "" {
		if v, ok := data["value"].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), nil
		}
		return "", fmt.Errorf("Vault secret reference %s needs #key to select a value", path)
	}
	v, ok := data[key].(string)
	if !ok || strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("Vault secret reference %s has no string value at #%s", path, key)
	}
	return strings.TrimSpace(v), nil
}

// Validate checks a reference shape only; it never resolves.
func Validate(kind, ref string) error {
	switch kind {
	case "ssm", "secretsManager", "vault":
		return validateStoreRef(kind, ref)
	case "env":
		if !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(ref) {
			return fmt.Errorf("secret reference {env: NAME} must be an environment variable name")
		}
	case "file":
		if !strings.HasPrefix(ref, "/") || strings.Contains(ref, "..") {
			return fmt.Errorf("secret reference {file: /path} must be an absolute path")
		}
	default:
		return fmt.Errorf("unknown secret reference kind %q (use env, file, ssm, secretsManager, or vault)", kind)
	}
	return nil
}

// Resolve resolves one reference customer-side. Fail closed on any error.
func Resolve(ctx context.Context, kind, ref string) (string, error) {
	if err := Validate(kind, ref); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	switch kind {
	case "env":
		v, ok := os.LookupEnv(ref)
		if !ok || strings.TrimSpace(v) == "" {
			return "", fmt.Errorf("secret env var %s is not set", ref)
		}
		return strings.TrimSpace(v), nil
	case "file":
		b, err := os.ReadFile(ref)
		if err != nil {
			return "", fmt.Errorf("read secret file: %w", err)
		}
		if strings.TrimSpace(string(b)) == "" {
			return "", fmt.Errorf("secret resolved empty (file %s)", ref)
		}
		return strings.TrimSpace(string(b)), nil
	case "ssm":
		return resolveSSMRef(ctx, ref)
	case "secretsManager":
		return resolveSecretsManagerRef(ctx, ref)
	default: // "vault"; Validate above rejected every other kind.
		return resolveVaultRef(ctx, ref)
	}
}

// ParseCentralRef parses the central/console reference grammar:
// "ssm:/path", "secrets-manager:name#key", "vault:secret/data/path#key",
// "env:NAME", "file:/path". A bare value never parses.
func ParseCentralRef(raw string) (kind, ref string, err error) {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(raw), ":")
	if !ok || rest == "" || strings.ContainsAny(raw, " \t\r\n") {
		return "", "", fmt.Errorf("secret reference must be ssm:/path, secrets-manager:name#key, vault:path#key, env:NAME, or file:/path (reference only, never a value)")
	}
	switch scheme {
	case "ssm":
		kind = "ssm"
	case "secrets-manager", "secretsManager":
		kind = "secretsManager"
	case "vault":
		kind = "vault"
	case "env":
		kind = "env"
	case "file":
		kind = "file"
	default:
		return "", "", fmt.Errorf("secret reference scheme %q is not allowed (use ssm, secrets-manager, vault, env, or file)", scheme)
	}
	if err := Validate(kind, rest); err != nil {
		return "", "", err
	}
	return kind, rest, nil
}
