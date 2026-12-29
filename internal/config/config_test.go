package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadNativeProxyDefaults(t *testing.T) {
	a := LoadNativeProxy()
	if a.Mode != ModeListener {
		t.Fatalf("expected default mode %q, got %q", ModeListener, a.Mode)
	}
	if a.DBType != "postgres" {
		t.Fatalf("expected default db type postgres, got %q", a.DBType)
	}
	if a.ListenAddr != ":15432" {
		t.Fatalf("expected default postgres listen addr, got %q", a.ListenAddr)
	}
	if a.MaskLanguage != "en" {
		t.Fatalf("expected default mask language en, got %q", a.MaskLanguage)
	}
	if a.PIIOverlayPollSeconds != 60 {
		t.Fatalf("expected default poll seconds 60, got %d", a.PIIOverlayPollSeconds)
	}
	if a.InjectCredentials || a.ClientTLSSelfSigned || a.WireMtlsIamAuthEnabled {
		t.Fatal("expected all boolean toggles to default false")
	}
}

func TestLoadNativeProxyCABundleInline(t *testing.T) {
	t.Setenv("CURLIX_AGENT_CA_BUNDLE_PEM", "-----BEGIN CERTIFICATE-----\ninline\n-----END CERTIFICATE-----")
	a := LoadNativeProxy()
	if string(a.CABundle) != "-----BEGIN CERTIFICATE-----\ninline\n-----END CERTIFICATE-----" {
		t.Fatalf("expected inline CA bundle, got %q", string(a.CABundle))
	}
}

func TestLoadNativeProxyCABundleFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, []byte("-----BEGIN CERTIFICATE-----\nfromfile\n-----END CERTIFICATE-----"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_AGENT_CA_BUNDLE_FILE", path)
	a := LoadNativeProxy()
	if string(a.CABundle) != "-----BEGIN CERTIFICATE-----\nfromfile\n-----END CERTIFICATE-----" {
		t.Fatalf("expected CA bundle read from file, got %q", string(a.CABundle))
	}
}

func TestLoadNativeProxyDefaultListenAddrByDBType(t *testing.T) {
	cases := map[string]string{"mysql": ":13306", "mongodb": ":27018", "mongo": ":27018", "postgres": ":15432", "unknown": ":15432"}
	for dbType, want := range cases {
		t.Setenv("CURLIX_AGENT_DB_TYPE", dbType)
		a := LoadNativeProxy()
		if a.ListenAddr != want {
			t.Errorf("db_type=%q: got listen addr %q, want %q", dbType, a.ListenAddr, want)
		}
	}
}

func TestLoadNativeProxyExplicitListenOverridesDefault(t *testing.T) {
	t.Setenv("CURLIX_AGENT_DB_TYPE", "mysql")
	t.Setenv("CURLIX_AGENT_LISTEN", ":9999")
	a := LoadNativeProxy()
	if a.ListenAddr != ":9999" {
		t.Fatalf("expected explicit listen addr to win, got %q", a.ListenAddr)
	}
}

func TestLoadNativeProxyTokenDefaultsPropagateToDerivedTokens(t *testing.T) {
	t.Setenv("CURLIX_AGENT_TOKEN", "shared-token")
	a := LoadNativeProxy()
	if a.PIIOverlayToken != "shared-token" {
		t.Fatalf("expected PIIOverlayToken to default to CURLIX_AGENT_TOKEN, got %q", a.PIIOverlayToken)
	}
	if a.CredentialExchangeToken != "shared-token" {
		t.Fatalf("expected CredentialExchangeToken to default to CURLIX_AGENT_TOKEN, got %q", a.CredentialExchangeToken)
	}
}

func TestLoadNativeProxyDerivedTokensDefaultToAgentKey(t *testing.T) {
	t.Setenv("CURLIX_AGENT_KEY", "curlix://org-1:key-token@gw.example.com?agent_id=agent-1")
	a := LoadNativeProxy()
	if a.PIIOverlayToken != "key-token" || a.CredentialExchangeToken != "key-token" {
		t.Fatalf("expected derived tokens to default to CURLIX_AGENT_KEY token, got overlay=%q exchange=%q", a.PIIOverlayToken, a.CredentialExchangeToken)
	}
}

func TestLoadNativeProxyDerivedTokensCanBeOverridden(t *testing.T) {
	t.Setenv("CURLIX_AGENT_TOKEN", "shared-token")
	t.Setenv("CURLIX_AGENT_PII_OVERLAY_TOKEN", "overlay-token")
	t.Setenv("CURLIX_AGENT_CREDENTIAL_EXCHANGE_TOKEN", "exchange-token")
	a := LoadNativeProxy()
	if a.PIIOverlayToken != "overlay-token" || a.CredentialExchangeToken != "exchange-token" {
		t.Fatalf("expected explicit overrides to win, got overlay=%q exchange=%q", a.PIIOverlayToken, a.CredentialExchangeToken)
	}
}

func TestLoadNativeProxyPollSecondsInvalidFallsBackToDefault(t *testing.T) {
	t.Setenv("CURLIX_AGENT_PII_OVERLAY_POLL_SECONDS", "not-a-number")
	a := LoadNativeProxy()
	if a.PIIOverlayPollSeconds != 60 {
		t.Fatalf("expected fallback to default 60 on invalid input, got %d", a.PIIOverlayPollSeconds)
	}
}

func TestLoadNativeProxyPollSecondsNegativeMeansFetchOnce(t *testing.T) {
	t.Setenv("CURLIX_AGENT_PII_OVERLAY_POLL_SECONDS", "-1")
	a := LoadNativeProxy()
	if a.PIIOverlayPollSeconds != -1 {
		t.Fatalf("expected -1 to pass through, got %d", a.PIIOverlayPollSeconds)
	}
}

func TestLoadNativeProxyParsesTargetsJSON(t *testing.T) {
	t.Setenv("CURLIX_AGENT_TARGETS", `[{"name":"prod","addr":"db:5432","db_type":"POSTGRES"}]`)
	a := LoadNativeProxy()
	if len(a.Targets) != 1 {
		t.Fatalf("expected one target, got %d", len(a.Targets))
	}
	if a.Targets[0].DBType != "postgres" {
		t.Fatalf("expected db_type to be lowercased, got %q", a.Targets[0].DBType)
	}
	target, ok := a.TargetByName("prod")
	if !ok || target.Addr != "db:5432" {
		t.Fatalf("TargetByName(prod) = %v, %v", target, ok)
	}
	if _, ok := a.TargetByName("missing"); ok {
		t.Fatal("expected TargetByName to report false for an unknown name")
	}
}

func TestLoadNativeProxyTargetsInvalidJSONReturnsNil(t *testing.T) {
	t.Setenv("CURLIX_AGENT_TARGETS", `not json`)
	a := LoadNativeProxy()
	if a.Targets != nil {
		t.Fatalf("expected nil targets on invalid JSON, got %v", a.Targets)
	}
}

func TestLoadNativeProxyParsesPIIOverlayJSON(t *testing.T) {
	t.Setenv("CURLIX_AGENT_PII_OVERLAY", `{"email":"[EMAIL]"}`)
	a := LoadNativeProxy()
	if a.PIIOverlay["email"].Token != "[EMAIL]" {
		t.Fatalf("unexpected overlay: %v", a.PIIOverlay)
	}
}

func TestLoadNativeProxyPIIOverlayInlineJSONNeverPartial(t *testing.T) {
	// The inline env var only ever supports a plain string (full-value replacement); a mapping
	// value there isn't a valid string, so json.Unmarshal into map[string]string fails and the
	// whole overlay comes back nil, per parseOverlay's contract.
	t.Setenv("CURLIX_AGENT_PII_OVERLAY", `{"credit_card":{"partial_mask":true}}`)
	a := LoadNativeProxy()
	if a.PIIOverlay != nil {
		t.Fatalf("expected nil overlay for a non-string inline value, got %v", a.PIIOverlay)
	}
}

func TestLoadNativeProxyPIIOverlayInvalidJSONReturnsNil(t *testing.T) {
	t.Setenv("CURLIX_AGENT_PII_OVERLAY", `not json`)
	a := LoadNativeProxy()
	if a.PIIOverlay != nil {
		t.Fatalf("expected nil overlay on invalid JSON, got %v", a.PIIOverlay)
	}
}

func TestLoadNativeProxyParsesPIIOverlayFileYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "overlay.yaml")
	yaml := "email: \"[EMAIL]\"\nssn: \"[SSN]\"\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_AGENT_PII_OVERLAY_FILE", path)
	a := LoadNativeProxy()
	if a.PIIOverlay["email"].Token != "[EMAIL]" || a.PIIOverlay["ssn"].Token != "[SSN]" {
		t.Fatalf("unexpected overlay: %v", a.PIIOverlay)
	}
}

func TestLoadNativeProxyParsesPIIOverlayFilePartialMaskRule(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "overlay.yaml")
	yaml := "email: \"[EMAIL]\"\ncredit_card:\n  partial_mask: true\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_AGENT_PII_OVERLAY_FILE", path)
	a := LoadNativeProxy()
	if a.PIIOverlay["email"].Token != "[EMAIL]" || a.PIIOverlay["email"].Partial {
		t.Fatalf("expected email to be a plain token rule, got %+v", a.PIIOverlay["email"])
	}
	if !a.PIIOverlay["credit_card"].Partial {
		t.Fatalf("expected credit_card to be a partial-mask rule, got %+v", a.PIIOverlay["credit_card"])
	}
}

func TestLoadNativeProxyParsesPIIOverlayFilePartialMaskParameters(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "overlay.yaml")
	yaml := "credit_card:\n  partial_mask:\n    keep_chars: 6\n    mask_char: \"#\"\n    keep_from: start\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_AGENT_PII_OVERLAY_FILE", path)
	a := LoadNativeProxy()
	rule, ok := a.PIIOverlay["credit_card"]
	if !ok || !rule.Partial || rule.PartialKeepChars != 6 || rule.PartialMaskChar != "#" || rule.PartialKeepFrom != "start" {
		t.Fatalf("unexpected parameterized partial-mask rule: %+v", rule)
	}
}

func TestLoadNativeProxySkipsInvalidPartialMaskParameters(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "overlay.yaml")
	yaml := "good:\n  partial_mask: true\nbad:\n  partial_mask:\n    keep_chars: 0\n    mask_char: \"##\"\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_AGENT_PII_OVERLAY_FILE", path)
	a := LoadNativeProxy()
	if !a.PIIOverlay["good"].Partial {
		t.Fatal("valid partial-mask rule should remain configured")
	}
	if _, ok := a.PIIOverlay["bad"]; ok {
		t.Fatal("invalid parameterized rule should be skipped")
	}
}

func TestLoadNativeProxyPIIOverlayFileSkipsUnrecognizedRuleShapeButKeepsOthers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "overlay.yaml")
	yaml := "email: \"[EMAIL]\"\nbad_column:\n  something_else: true\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_AGENT_PII_OVERLAY_FILE", path)
	a := LoadNativeProxy()
	if a.PIIOverlay["email"].Token != "[EMAIL]" {
		t.Fatalf("expected valid rule to survive alongside a bad one, got %v", a.PIIOverlay)
	}
	if _, ok := a.PIIOverlay["bad_column"]; ok {
		t.Fatalf("expected unrecognized rule shape to be skipped, got %v", a.PIIOverlay["bad_column"])
	}
}

func TestLoadNativeProxyPIIOverlayFileTakesPriorityOverInline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "overlay.yaml")
	if err := os.WriteFile(path, []byte("email: \"[FROM-FILE]\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_AGENT_PII_OVERLAY_FILE", path)
	t.Setenv("CURLIX_AGENT_PII_OVERLAY", `{"email":"[FROM-ENV]"}`)
	a := LoadNativeProxy()
	if a.PIIOverlay["email"].Token != "[FROM-FILE]" {
		t.Fatalf("expected overlay file to take priority, got %v", a.PIIOverlay)
	}
}

func TestLoadNativeProxyPIIOverlayFileMissingFallsBackToInline(t *testing.T) {
	t.Setenv("CURLIX_AGENT_PII_OVERLAY_FILE", filepath.Join(t.TempDir(), "missing.yaml"))
	t.Setenv("CURLIX_AGENT_PII_OVERLAY", `{"email":"[FROM-ENV]"}`)
	a := LoadNativeProxy()
	if a.PIIOverlay["email"].Token != "[FROM-ENV]" {
		t.Fatalf("expected fallback to inline overlay, got %v", a.PIIOverlay)
	}
}

func TestLoadNativeProxyPIIOverlayFileInvalidYAMLFallsBackToInline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "overlay.yaml")
	if err := os.WriteFile(path, []byte(":\n  - not: [valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_AGENT_PII_OVERLAY_FILE", path)
	t.Setenv("CURLIX_AGENT_PII_OVERLAY", `{"email":"[FROM-ENV]"}`)
	a := LoadNativeProxy()
	if a.PIIOverlay["email"].Token != "[FROM-ENV]" {
		t.Fatalf("expected fallback to inline overlay, got %v", a.PIIOverlay)
	}
}

func TestLoadNativeProxyParsesMaskEntitiesCSV(t *testing.T) {
	t.Setenv("CURLIX_AGENT_MASK_ENTITIES", " email_address ,US_SSN,,CREDIT_CARD")
	a := LoadNativeProxy()
	want := []string{"EMAIL_ADDRESS", "US_SSN", "CREDIT_CARD"}
	if len(a.MaskEntities) != len(want) {
		t.Fatalf("unexpected entities: %v", a.MaskEntities)
	}
	for i, e := range want {
		if a.MaskEntities[i] != e {
			t.Fatalf("unexpected entities: %v", a.MaskEntities)
		}
	}
}

func TestLoadNativeProxyMaskEntitiesEmptyReturnsNil(t *testing.T) {
	a := LoadNativeProxy()
	if a.MaskEntities != nil {
		t.Fatalf("expected nil entities by default, got %v", a.MaskEntities)
	}
}

func TestLoadNativeProxyParsesMaskAnonymizersJSON(t *testing.T) {
	t.Setenv("CURLIX_AGENT_MASK_ANONYMIZERS", `{"US_SSN":{"type":"mask","masking_char":"*","chars_to_mask":5}}`)
	a := LoadNativeProxy()
	ssn, ok := a.MaskAnonymizers["US_SSN"].(map[string]any)
	if !ok || ssn["type"] != "mask" {
		t.Fatalf("unexpected anonymizers: %v", a.MaskAnonymizers)
	}
}

func TestLoadNativeProxyMaskAnonymizersInvalidJSONReturnsNil(t *testing.T) {
	t.Setenv("CURLIX_AGENT_MASK_ANONYMIZERS", `not json`)
	a := LoadNativeProxy()
	if a.MaskAnonymizers != nil {
		t.Fatalf("expected nil anonymizers on invalid JSON, got %v", a.MaskAnonymizers)
	}
}

func TestLoadNativeProxyParsesMaskAllowListCSVPreservingCase(t *testing.T) {
	t.Setenv("CURLIX_AGENT_MASK_ALLOW_LIST", " support@example.com ,555-0100,,Some-Value")
	a := LoadNativeProxy()
	want := []string{"support@example.com", "555-0100", "Some-Value"}
	if len(a.MaskAllowList) != len(want) {
		t.Fatalf("unexpected allow list: %v", a.MaskAllowList)
	}
	for i, e := range want {
		if a.MaskAllowList[i] != e {
			t.Fatalf("unexpected allow list: %v", a.MaskAllowList)
		}
	}
}

func TestLoadNativeProxyMaskAllowListEmptyReturnsNil(t *testing.T) {
	a := LoadNativeProxy()
	if a.MaskAllowList != nil {
		t.Fatalf("expected nil allow list by default, got %v", a.MaskAllowList)
	}
}

func TestLoadNativeProxyMaskAllowListMatchDefaultsToExact(t *testing.T) {
	a := LoadNativeProxy()
	if a.MaskAllowListMatch != "exact" {
		t.Fatalf("expected default allow list match %q, got %q", "exact", a.MaskAllowListMatch)
	}
}

func TestLoadNativeProxyMaskAllowListMatchHonorsRegex(t *testing.T) {
	t.Setenv("CURLIX_AGENT_MASK_ALLOW_LIST_MATCH", "regex")
	a := LoadNativeProxy()
	if a.MaskAllowListMatch != "regex" {
		t.Fatalf("expected allow list match %q, got %q", "regex", a.MaskAllowListMatch)
	}
}

func TestLoadNativeProxyMaskRegexFlagsUnsetByDefault(t *testing.T) {
	t.Setenv("CURLIX_AGENT_MASK_REGEX_FLAGS", "")
	a := LoadNativeProxy()
	if a.MaskRegexFlags != nil {
		t.Fatalf("expected regex flags to be unset by default, got %v", *a.MaskRegexFlags)
	}
}

func TestLoadNativeProxyMaskRegexFlagsAcceptsExplicitZero(t *testing.T) {
	t.Setenv("CURLIX_AGENT_MASK_REGEX_FLAGS", "0")
	a := LoadNativeProxy()
	if a.MaskRegexFlags == nil || *a.MaskRegexFlags != 0 {
		t.Fatalf("expected explicit regex flags zero to be preserved, got %v", a.MaskRegexFlags)
	}
}

func TestLoadNativeProxyMaskRegexFlagsIgnoresInvalidOrNegativeValues(t *testing.T) {
	for _, value := range []string{"not-an-int", "-1"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("CURLIX_AGENT_MASK_REGEX_FLAGS", value)
			a := LoadNativeProxy()
			if a.MaskRegexFlags != nil {
				t.Fatalf("expected invalid regex flags %q to be ignored, got %v", value, *a.MaskRegexFlags)
			}
		})
	}
}

func TestLoadNativeProxyMaskModeDefaultsToBestEffort(t *testing.T) {
	a := LoadNativeProxy()
	if a.MaskMode != ModeStrict {
		t.Fatalf("expected default mask mode %q, got %q", ModeStrict, a.MaskMode)
	}
	if !a.MaskStrict() || a.MaskOff() {
		t.Fatal("expected strict fail-closed default, not off")
	}
}

func TestLoadNativeProxyMaskModeStrict(t *testing.T) {
	t.Setenv("CURLIX_AGENT_MASK_MODE", "STRICT")
	a := LoadNativeProxy()
	if !a.MaskStrict() {
		t.Fatalf("expected strict mode (case-insensitive), got %q", a.MaskMode)
	}
}

func TestLoadNativeProxyPEMFromInlineEnv(t *testing.T) {
	t.Setenv("CURLIX_AGENT_CLIENT_TLS_CERT_PEM", "inline-cert-pem")
	a := LoadNativeProxy()
	if string(a.ClientTLSCertPEM) != "inline-cert-pem" {
		t.Fatalf("expected inline PEM to be used, got %q", a.ClientTLSCertPEM)
	}
}

func TestLoadNativeProxyPEMFromFileEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(path, []byte("file-cert-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_AGENT_CLIENT_TLS_CERT_FILE", path)
	a := LoadNativeProxy()
	if string(a.ClientTLSCertPEM) != "file-cert-pem" {
		t.Fatalf("expected file PEM to be used, got %q", a.ClientTLSCertPEM)
	}
}

func TestLoadNativeProxyPEMInlineTakesPriorityOverFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(path, []byte("file-cert-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURLIX_AGENT_CLIENT_TLS_CERT_FILE", path)
	t.Setenv("CURLIX_AGENT_CLIENT_TLS_CERT_PEM", "inline-cert-pem")
	a := LoadNativeProxy()
	if string(a.ClientTLSCertPEM) != "inline-cert-pem" {
		t.Fatalf("expected inline PEM to take priority, got %q", a.ClientTLSCertPEM)
	}
}

func TestLoadNativeProxyPEMFromMissingFileReturnsNil(t *testing.T) {
	t.Setenv("CURLIX_AGENT_CLIENT_TLS_CERT_FILE", "/nonexistent/path/cert.pem")
	a := LoadNativeProxy()
	if a.ClientTLSCertPEM != nil {
		t.Fatalf("expected nil PEM when file read fails, got %q", a.ClientTLSCertPEM)
	}
}

func TestClientTLSConfigured(t *testing.T) {
	cases := []struct {
		name string
		a    NativeProxy
		want bool
	}{
		{"none", NativeProxy{}, false},
		{"self-signed", NativeProxy{ClientTLSSelfSigned: true}, true},
		{"cert-only", NativeProxy{ClientTLSCertPEM: []byte("c")}, false},
		{"cert-and-key", NativeProxy{ClientTLSCertPEM: []byte("c"), ClientTLSKeyPEM: []byte("k")}, true},
	}
	for _, c := range cases {
		if got := c.a.ClientTLSConfigured(); got != c.want {
			t.Errorf("%s: ClientTLSConfigured() = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestUpstreamTLSEnabled(t *testing.T) {
	cases := map[string]bool{
		"":            false,
		"disable":     false,
		"disabled":    false,
		"off":         false,
		"false":       false,
		"prefer":      true,
		"require":     true,
		"verify-ca":   true,
		"verify-full": true,
		"REQUIRE":     true,
	}
	for mode, want := range cases {
		a := NativeProxy{UpstreamTLSMode: mode}
		if got := a.UpstreamTLSEnabled(); got != want {
			t.Errorf("mode=%q: UpstreamTLSEnabled() = %v, want %v", mode, got, want)
		}
	}
}

func TestWireMtlsConfigured(t *testing.T) {
	cases := []struct {
		name string
		a    NativeProxy
		want bool
	}{
		{"none", NativeProxy{}, false},
		{"iam-auth", NativeProxy{WireMtlsIamAuthEnabled: true}, true},
		{"cert-key-pair", NativeProxy{WireMtlsClientCertPEM: []byte("c"), WireMtlsClientKeyPEM: []byte("k")}, true},
		{"cert-only", NativeProxy{WireMtlsClientCertPEM: []byte("c")}, false},
		{"enroll-url", NativeProxy{WireMtlsEnrollURL: "https://app"}, true},
	}
	for _, c := range cases {
		if got := c.a.WireMtlsConfigured(); got != c.want {
			t.Errorf("%s: WireMtlsConfigured() = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestLoadAgentDefaultsAndFallbacks(t *testing.T) {
	t.Setenv("CURLIX_AGENT_GATEWAY", "gw:7100")
	t.Setenv("CURLIX_AGENT_AGENT_ID", "agent-a")
	e := LoadAgent()
	if e.GatewayAddr != "gw:7100" {
		t.Fatalf("expected Gateway to fall back to CURLIX_AGENT_GATEWAY, got %q", e.GatewayAddr)
	}
	if e.AgentID != "agent-a" {
		t.Fatalf("expected AgentID to fall back to CURLIX_AGENT_AGENT_ID, got %q", e.AgentID)
	}
	// QueryAgentID falls back to the raw CURLIX_AGENT_ID env var, not the already-resolved AgentID
	// field — so setting only CURLIX_AGENT_AGENT_ID (AgentID's own fallback) does not propagate here.
	if e.QueryAgentID != "" {
		t.Fatalf("expected QueryAgentID empty when only CURLIX_AGENT_AGENT_ID is set, got %q", e.QueryAgentID)
	}
	if e.QueryMaxSessions != 8 {
		t.Fatalf("expected default QueryMaxSessions 8, got %d", e.QueryMaxSessions)
	}
	// QueryTrustDomain is cosmetic and shared with TrustDomain/WireMtlsTrustDomain via the single
	// CURLIX_AGENT_TRUST_DOMAIN env var — LoadAgent leaves it empty when unset rather than hardcoding a
	// default here; querytransport.spiffeID applies its own default when given "".
	if e.QueryTrustDomain != "" {
		t.Fatalf("expected empty query trust domain when CURLIX_AGENT_TRUST_DOMAIN is unset, got %q", e.QueryTrustDomain)
	}
}

func TestLoadAgentIamAuth(t *testing.T) {
	t.Setenv("CURLIX_AGENT_IAM_AUTH", "true")
	t.Setenv("CURLIX_AGENT_IAM_ENROLL_URL", "https://api.example.com")
	e := LoadAgent()
	if !e.IamAuthEnabled {
		t.Fatal("expected IamAuthEnabled true when CURLIX_AGENT_IAM_AUTH is set")
	}
	if e.IamEnrollURL != "https://api.example.com" {
		t.Fatalf("expected IamEnrollURL %q, got %q", "https://api.example.com", e.IamEnrollURL)
	}
}

func TestLoadAgentIamAuthDefaultsOff(t *testing.T) {
	e := LoadAgent()
	if e.IamAuthEnabled {
		t.Fatal("expected IamAuthEnabled false by default")
	}
}

func TestLoadAgentAgentKeyOverridesToken(t *testing.T) {
	t.Setenv("CURLIX_AGENT_TOKEN", "one-time-enrollment-token")
	t.Setenv("CURLIX_AGENT_KEY", "reusable-agent-key")
	e := LoadAgent()
	if e.AgentKey != "reusable-agent-key" {
		t.Fatalf("expected AgentKey %q, got %q", "reusable-agent-key", e.AgentKey)
	}
	if e.Token != "reusable-agent-key" {
		t.Fatalf("expected CURLIX_AGENT_KEY to win over CURLIX_AGENT_TOKEN, got %q", e.Token)
	}
	if !e.ReusableAgentKeyConfigured() {
		t.Fatal("expected ReusableAgentKeyConfigured true when CURLIX_AGENT_KEY is set")
	}
}

func TestLoadAgentAgentKeyUnsetLeavesTokenAndDefaultsFalse(t *testing.T) {
	t.Setenv("CURLIX_AGENT_TOKEN", "one-time-enrollment-token")
	e := LoadAgent()
	if e.AgentKey != "" {
		t.Fatalf("expected empty AgentKey by default, got %q", e.AgentKey)
	}
	if e.Token != "one-time-enrollment-token" {
		t.Fatalf("expected Token unchanged when CURLIX_AGENT_KEY is unset, got %q", e.Token)
	}
	if e.ReusableAgentKeyConfigured() {
		t.Fatal("expected ReusableAgentKeyConfigured false by default")
	}
}

// TestLoadAgentAgentKeyDSNDerivesGatewayHostAndCA is a regression test for a bug where a
// CURLIX_AGENT_KEY given as a full curlix://org:token@host?...&ca=... DSN (not a bare
// token) never had its embedded gateway host/CA honored — LoadAgent only ever parsed CURLIX_AGENT_KEY
// for that, so GatewayAddr silently fell through to the ambiguous CURLIX_AGENT_GATEWAY var (the
// wire-proxy tunnel's target in a deployment that also configures nativeProxy), dialing the wrong
// host with the wrong CA and failing every call-home with "certificate signed by unknown
// authority". CURLIX_AGENT_GATEWAY is set here specifically to prove it's NOT what wins.
func TestLoadAgentAgentKeyDSNDerivesGatewayHostAndCA(t *testing.T) {
	caB64 := base64.StdEncoding.EncodeToString([]byte("-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n"))
	t.Setenv("CURLIX_AGENT_KEY", "curlix://org-1:tok-1@enroll.example.com?agent_id=conn-1&ca="+caB64)
	t.Setenv("CURLIX_AGENT_NATIVE_GATEWAY", "wire.example.com:8010") // the wire-proxy tunnel's target, must NOT win
	e := LoadAgent()
	if e.GatewayAddr != "enroll.example.com:8010" {
		t.Fatalf("expected GatewayAddr derived from CURLIX_AGENT_KEY's DSN host, got %q", e.GatewayAddr)
	}
	if string(e.CABundle) != "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n" {
		t.Fatalf("expected CABundle derived from CURLIX_AGENT_KEY's ca= param, got %q", e.CABundle)
	}
}

// TestLoadAgentBareAgentKeyUnaffected ensures the bare-token
// CURLIX_AGENT_KEY shape (not a DSN) is untouched by the fallback parse.
func TestLoadAgentBareAgentKeyUnaffected(t *testing.T) {
	t.Setenv("CURLIX_AGENT_KEY", "opaque-bearer-token")
	t.Setenv("CURLIX_AGENT_NATIVE_GATEWAY", "wire.example.com:8010")
	e := LoadAgent()
	if e.GatewayAddr != "" {
		t.Fatalf("expected bare-token agent key to leave agent GatewayAddr unset, got %q", e.GatewayAddr)
	}
	if e.NativeProxy.GatewayAddr != "wire.example.com:8010" {
		t.Fatalf("expected wire proxy GatewayAddr from CURLIX_AGENT_NATIVE_GATEWAY, got %q", e.NativeProxy.GatewayAddr)
	}
	if e.AgentKey != "opaque-bearer-token" {
		t.Fatalf("expected AgentKey unchanged, got %q", e.AgentKey)
	}
}

func TestLoadNativeProxyAgentKeyConfigured(t *testing.T) {
	t.Setenv("CURLIX_AGENT_KEY", "reusable-agent-key")
	a := LoadNativeProxy()
	if a.AgentKey != "reusable-agent-key" {
		t.Fatalf("expected AgentKey %q, got %q", "reusable-agent-key", a.AgentKey)
	}
	if !a.ReusableAgentKeyConfigured() {
		t.Fatal("expected ReusableAgentKeyConfigured true when CURLIX_AGENT_KEY is set")
	}
}

func TestLoadNativeProxyAgentKeyUnsetDefaultsFalse(t *testing.T) {
	a := LoadNativeProxy()
	if a.AgentKey != "" {
		t.Fatalf("expected empty AgentKey by default, got %q", a.AgentKey)
	}
	if a.ReusableAgentKeyConfigured() {
		t.Fatal("expected ReusableAgentKeyConfigured false by default")
	}
}

// TestLoadAgentTrustDomainSharedAcrossIdentities verifies CURLIX_AGENT_TRUST_DOMAIN feeds
// TrustDomain, QueryTrustDomain, and NativeProxy.WireMtlsTrustDomain identically — the single knob
// that replaced CURLIX_AGENT_SPIFFE_TRUST_DOMAIN / CURLIX_AGENT_GATEWAY_SPIFFE_TRUST_DOMAIN /
// CURLIX_AGENT_NATIVE_MTLS_TRUST_DOMAIN.
func TestLoadAgentTrustDomainSharedAcrossIdentities(t *testing.T) {
	t.Setenv("CURLIX_AGENT_TRUST_DOMAIN", "acme.example")
	e := LoadAgent()
	if e.TrustDomain != "acme.example" {
		t.Fatalf("expected TrustDomain %q, got %q", "acme.example", e.TrustDomain)
	}
	if e.QueryTrustDomain != "acme.example" {
		t.Fatalf("expected QueryTrustDomain %q, got %q", "acme.example", e.QueryTrustDomain)
	}
	if e.NativeProxy.WireMtlsTrustDomain != "acme.example" {
		t.Fatalf("expected NativeProxy.WireMtlsTrustDomain %q, got %q", "acme.example", e.NativeProxy.WireMtlsTrustDomain)
	}
}

func TestLoadAgentQueryAgentIDFallsBackToExplicitAgentID(t *testing.T) {
	t.Setenv("CURLIX_AGENT_ID", "agent-1")
	e := LoadAgent()
	if e.QueryAgentID != "agent-1" {
		t.Fatalf("expected QueryAgentID to fall back to CURLIX_AGENT_ID, got %q", e.QueryAgentID)
	}
}

func TestLoadAgentExplicitAgentGatewayWins(t *testing.T) {
	t.Setenv("CURLIX_AGENT_KEY", "curlix://org-1:tok-1@key-gw.example.com")
	t.Setenv("CURLIX_AGENT_GATEWAY", "agent-gw:7100")
	e := LoadAgent()
	if e.GatewayAddr != "agent-gw:7100" {
		t.Fatalf("expected CURLIX_AGENT_GATEWAY to win, got %q", e.GatewayAddr)
	}
}

func TestQueryEnabled(t *testing.T) {
	if (Agent{}).QueryEnabled() {
		t.Fatal("expected QueryEnabled false when QueryGateway is empty")
	}
	if !(Agent{QueryGateway: "gw:7200"}).QueryEnabled() {
		t.Fatal("expected QueryEnabled true when QueryGateway is set")
	}
}

func TestNativeProxyEnabled(t *testing.T) {
	cases := []struct {
		name string
		e    Agent
		want bool
	}{
		{"listener-no-upstream", Agent{NativeProxy: NativeProxy{Mode: ModeListener}}, false},
		{"listener-with-upstream", Agent{NativeProxy: NativeProxy{Mode: ModeListener, UpstreamAddr: "db:5432"}}, true},
		{"tunnel-no-gateway", Agent{NativeProxy: NativeProxy{Mode: ModeTunnel}}, false},
		{"tunnel-with-gateway", Agent{NativeProxy: NativeProxy{Mode: ModeTunnel, GatewayAddr: "gw:7100"}}, true},
	}
	for _, c := range cases {
		if got := c.e.NativeProxyEnabled(); got != c.want {
			t.Errorf("%s: NativeProxyEnabled() = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestLoadGatewayDefaults(t *testing.T) {
	g := LoadGateway()
	if g.AgentListen != ":8010" {
		t.Fatalf("expected default agent listen, got %q", g.AgentListen)
	}
	if g.RequireOrgID {
		t.Fatal("expected RequireOrgID false by default when no control plane URL is set")
	}
	if g.ClientConnPerMin != 0 {
		t.Fatalf("expected default 0 conn/min, got %d", g.ClientConnPerMin)
	}
	if g.OrgMaxConcurrentClients != 0 {
		t.Fatalf("expected default 0 (unlimited) concurrent-connection ceiling without a control plane URL, got %d", g.OrgMaxConcurrentClients)
	}
	if g.WireMtlsConfigured() {
		t.Fatal("expected WireMtlsConfigured false without a CA bundle")
	}
}

func TestLoadGatewayControlPlaneURLDefaultsRequireOrgIDAndRateLimit(t *testing.T) {
	t.Setenv("CURLIX_GATEWAY_CONTROL_PLANE_URL", "https://app.example.com")
	g := LoadGateway()
	if !g.RequireOrgID {
		t.Fatal("expected RequireOrgID to default true once a control plane URL is set")
	}
	if g.ClientConnPerMin != 60 {
		t.Fatalf("expected default rate limit 60 once a control plane URL is set, got %d", g.ClientConnPerMin)
	}
	if g.OrgMaxConcurrentClients != 1000 {
		t.Fatalf("expected default concurrent-connection ceiling 1000 once a control plane URL is set, got %d", g.OrgMaxConcurrentClients)
	}
}

// TestLoadGatewayExplicitOrgMaxConcurrentClientsOverridesDefault confirms an operator-set value
// takes priority over the control-plane-URL auto-default, matching ClientConnPerMin's own
// override behavior.
func TestLoadGatewayExplicitOrgMaxConcurrentClientsOverridesDefault(t *testing.T) {
	t.Setenv("CURLIX_GATEWAY_CONTROL_PLANE_URL", "https://app.example.com")
	t.Setenv("CURLIX_GATEWAY_ORG_MAX_CONCURRENT_CLIENTS", "5")
	g := LoadGateway()
	if g.OrgMaxConcurrentClients != 5 {
		t.Fatalf("expected explicit override 5, got %d", g.OrgMaxConcurrentClients)
	}
}

func TestLoadGatewayExplicitRequireOrgIDOverridesDefault(t *testing.T) {
	t.Setenv("CURLIX_GATEWAY_CONTROL_PLANE_URL", "https://app.example.com")
	t.Setenv("CURLIX_GATEWAY_REQUIRE_ORG_ID", "false")
	g := LoadGateway()
	if g.RequireOrgID {
		t.Fatal("expected explicit false to override the control-plane-URL default")
	}
}

func TestLoadGatewayParsesClientsJSON(t *testing.T) {
	t.Setenv("CURLIX_GATEWAY_CLIENTS", `[{"addr":":5433","org_id":"org-1","target":"prod"}]`)
	g := LoadGateway()
	if len(g.Clients) != 1 || g.Clients[0].OrgID != "org-1" {
		t.Fatalf("unexpected clients: %v", g.Clients)
	}
}

func TestLoadGatewayClientsInvalidJSONReturnsNil(t *testing.T) {
	t.Setenv("CURLIX_GATEWAY_CLIENTS", `not json`)
	g := LoadGateway()
	if g.Clients != nil {
		t.Fatalf("expected nil clients on invalid JSON, got %v", g.Clients)
	}
}

func TestLoadGatewayWireMtlsConfigured(t *testing.T) {
	t.Setenv("CURLIX_GATEWAY_MTLS_CA_BUNDLE_PEM", "ca-bundle")
	g := LoadGateway()
	if !g.WireMtlsConfigured() {
		t.Fatal("expected WireMtlsConfigured true once a CA bundle is set")
	}
}

func TestTruthy(t *testing.T) {
	truthyVals := []string{"1", "true", "TRUE", "yes", "on", " 1 "}
	for _, v := range truthyVals {
		if !truthy(v) {
			t.Errorf("truthy(%q) = false, want true", v)
		}
	}
	falsyVals := []string{"", "0", "false", "no", "off", "garbage"}
	for _, v := range falsyVals {
		if truthy(v) {
			t.Errorf("truthy(%q) = true, want false", v)
		}
	}
}

func TestEnvTrimsAndFallsBackToDefault(t *testing.T) {
	t.Setenv("CURLIX_AGENT_TEST_KEY", "  spaced-value  ")
	if got := env("CURLIX_AGENT_TEST_KEY", "def"); got != "spaced-value" {
		t.Fatalf("expected trimmed value, got %q", got)
	}
	if got := env("CURLIX_AGENT_UNSET_KEY_XYZ", "def"); got != "def" {
		t.Fatalf("expected default for unset key, got %q", got)
	}
}

func TestLoadAgentCallHomeOff(t *testing.T) {
	t.Setenv("CURLIX_AGENT_KEY", "curlix://local:tok@gateway:8010?agent_id=agent-1")
	t.Setenv("CURLIX_AGENT_GATEWAY", "off")
	t.Setenv("CURLIX_AGENT_GATEWAY_ADDR", "off")
	cfg := LoadAgent()
	if cfg.GatewayAddr != "" || cfg.QueryGateway != "" || cfg.QueryEnabled() {
		t.Fatalf("off must disable dispatch/query call-home: gateway=%q query=%q", cfg.GatewayAddr, cfg.QueryGateway)
	}
}
