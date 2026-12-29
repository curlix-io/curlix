package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAuthYAML: agent.auth (SAML + SCIM) round-trips from nested YAML
// to the CURLIX_AGENT_AUTH JSON form; the SCIM token resolves only
// from an {env:}/{file:} reference.
func TestAuthYAML(t *testing.T) {
	t.Setenv("CURLIX_TEST_SCIM_TOKEN", "scim-token-1234567890")
	values, _, _, err := ParseConfigYAML([]byte(`
agent:
  auth:
    listen: 127.0.0.1:18090
    saml:
      entityId: https://app.example.com/saml
      acsUrl: https://app.example.com/saml/acs
      idpEntityId: https://idp.example.com
      idpSsoUrl: https://idp.example.com/sso
      idpCertFile: /etc/curlix/idp.pem
      spCertFile: /etc/curlix/sp.pem
      groups: [admins, operators]
      groupAttribute: memberOf
    scim:
      token: {env: CURLIX_TEST_SCIM_TOKEN}
`))
	if err != nil {
		t.Fatal(err)
	}
	auth := values["CURLIX_AGENT_AUTH"].value
	for _, want := range []string{
		`"listen":"127.0.0.1:18090"`, `"entityId":"https://app.example.com/saml"`,
		`"acsUrl":"https://app.example.com/saml/acs"`, `"idpEntityId":"https://idp.example.com"`,
		`"idpSsoUrl":"https://idp.example.com/sso"`, `"idpCertFile":"/etc/curlix/idp.pem"`,
		`"spCertFile":"/etc/curlix/sp.pem"`, `"groups":["admins","operators"]`,
		`"groupAttribute":"memberOf"`, `"token":"scim-token-1234567890"`,
	} {
		if !strings.Contains(auth, want) {
			t.Errorf("auth JSON missing %s: %s", want, auth)
		}
	}
	if !isSecretKey("CURLIX_AGENT_AUTH") {
		t.Error("CURLIX_AGENT_AUTH must be treated as secret (contains SCIM token)")
	}

	// SCIM token from file; SAML-only and SCIM-only shapes.
	tokenPath := filepath.Join(t.TempDir(), "scim-token")
	if err := os.WriteFile(tokenPath, []byte("file-token-1234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	values, _, _, err = ParseConfigYAML([]byte(`
agent:
  auth:
    listen: 127.0.0.1:18090
    scim:
      token: {file: ` + tokenPath + `}
`))
	if err != nil {
		t.Fatal(err)
	}
	if auth := values["CURLIX_AGENT_AUTH"].value; !strings.Contains(auth, "file-token-1234567890") || strings.Contains(auth, `"saml"`) {
		t.Errorf("scim-only auth JSON = %s", auth)
	}

	// Inline SCIM token is rejected by the secret-ref schema.
	if _, _, _, err := ParseConfigYAML([]byte(`
agent:
  auth:
    listen: 127.0.0.1:18090
    scim:
      token: inline-token-1234567890
`)); err == nil {
		t.Fatal("inline scim token must be rejected")
	}
	// Unset env reference is a startup error, not an empty token.
	if _, _, _, err := ParseConfigYAML([]byte(`
agent:
  auth:
    listen: 127.0.0.1:18090
    scim:
      token: {env: CURLIX_TEST_SCIM_TOKEN_UNSET}
`)); err == nil || !strings.Contains(err.Error(), "agent.auth.scim.token") {
		t.Fatalf("unset token env err = %v", err)
	}
}

func TestDoctorIdentityAuth(t *testing.T) {
	covCleanEnv(t)
	t.Setenv("CURLIX_AGENT_AUTH", `{"listen":"127.0.0.1:18090","saml":{"entityId":"x"},"scim":{"token":"t"}}`)
	covCheck(t, Doctor(RoleAgent), "identity auth", "ok")
	t.Setenv("CURLIX_AGENT_AUTH", `{"listen":"127.0.0.1:18090","scim":{"token":"t"}}`)
	covCheck(t, Doctor(RoleAgent), "identity auth", "ok")
	t.Setenv("CURLIX_AGENT_AUTH", "not json")
	covCheck(t, Doctor(RoleAgent), "identity auth", "error")
}
