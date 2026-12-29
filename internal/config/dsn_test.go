package config

import (
	"encoding/base64"
	"reflect"
	"testing"
)

func TestParseAgentKeyDSNEmptyReturnsZeroValue(t *testing.T) {
	k, err := parseAgentKey("")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(k, AgentKeyDSN{}) {
		t.Fatalf("expected zero value, got %+v", k)
	}
}

func TestParseAgentKeyDSNFull(t *testing.T) {
	k, err := parseAgentKey("curlix://org-1:tok-abc@gw.example.com?agent_id=agent-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := AgentKeyDSN{OrgID: "org-1", EnrollmentToken: "tok-abc", GatewayHost: "gw.example.com", AgentID: "agent-1"}
	if !reflect.DeepEqual(k, want) {
		t.Fatalf("got %+v, want %+v", k, want)
	}
}

func TestParseAgentKeyDSNWithCABundle(t *testing.T) {
	pem := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(pem))
	k, err := parseAgentKey("curlix://org-1:tok-abc@gw.example.com?ca=" + encoded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(k.CABundlePEM) != pem {
		t.Fatalf("expected CA bundle %q, got %q", pem, string(k.CABundlePEM))
	}
}

func TestParseAgentKeyDSNWithoutCABundleLeavesItEmpty(t *testing.T) {
	k, err := parseAgentKey("curlix://org-1:tok-abc@gw.example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(k.CABundlePEM) != 0 {
		t.Fatalf("expected empty CA bundle, got %q", string(k.CABundlePEM))
	}
}

func TestParseAgentKeyDSNMalformedCABundleErrors(t *testing.T) {
	if _, err := parseAgentKey("curlix://org-1:tok-abc@gw.example.com?ca=not-valid-base64!!!"); err == nil {
		t.Fatal("expected error for malformed ca parameter")
	}
}

func TestParseAgentKeyDSNMinimal(t *testing.T) {
	k, err := parseAgentKey("curlix://org-1:tok-abc@gw.example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if k.OrgID != "org-1" || k.EnrollmentToken != "tok-abc" || k.GatewayHost != "gw.example.com" {
		t.Fatalf("unexpected result: %+v", k)
	}
	if k.AgentID != "" {
		t.Fatalf("expected optional fields empty, got %+v", k)
	}
}

func TestParseAgentKeyDSNWrongSchemeErrors(t *testing.T) {
	if _, err := parseAgentKey("grpcs://org-1:tok@gw.example.com"); err == nil {
		t.Fatal("expected error for wrong scheme")
	}
}

func TestParseAgentKeyDSNMissingHostErrors(t *testing.T) {
	if _, err := parseAgentKey("curlix://org-1:tok@"); err == nil {
		t.Fatal("expected error for missing host")
	}
}

func TestParseAgentKeyDSNMissingOrgIDErrors(t *testing.T) {
	if _, err := parseAgentKey("curlix://gw.example.com"); err == nil {
		t.Fatal("expected error for missing org id")
	}
}

func TestParseAgentKeyDSNMalformedURLErrors(t *testing.T) {
	if _, err := parseAgentKey("curlix://%zz"); err == nil {
		t.Fatal("expected error for malformed URL")
	}
}

func TestHostPortEmptyHost(t *testing.T) {
	if got := hostPort("", "7100"); got != "" {
		t.Fatalf("expected empty string, got %q", got)
	}
}

func TestHostPortAppendsPort(t *testing.T) {
	if got := hostPort("gw.example.com", "7100"); got != "gw.example.com:7100" {
		t.Fatalf("got %q", got)
	}
	// A DSN host already carrying the :8010 mux port is kept as-is.
	if got := hostPort("enroll.curlix.io:8010", "7100"); got != "enroll.curlix.io:8010" {
		t.Fatalf("got %q", got)
	}
}

func TestMuxAddrDerivesSNIHosts(t *testing.T) {
	cases := map[string]string{
		"enroll":  "enroll.curlix.io:8010",
		"gateway": "gateway.curlix.io:8010",
	}
	for label, want := range cases {
		if got := muxAddr("enroll.curlix.io:8010", label); got != want {
			t.Errorf("muxAddr(enroll.curlix.io:8010, %q) = %q, want %q", label, got, want)
		}
	}
	if got := muxAddr("curlix.io", "enroll"); got != "enroll.curlix.io:8010" {
		t.Errorf("bare domain: got %q", got)
	}
	if got := muxAddr("gw.example.com", "gateway"); got != "gw.example.com:8010" {
		t.Errorf("custom host: got %q", got)
	}
}

func TestParseAgentKeyQueryHostFailsClosed(t *testing.T) {
	if _, err := parseAgentKey("curlix://org-1:tok@query.curlix.io:8010"); err == nil {
		t.Fatal("expected query.* DSN host to be rejected")
	}
	if got := muxAddr("enroll.curlix.io:8010", "gateway"); got != "gateway.curlix.io:8010" {
		t.Fatalf("enroll->gateway derivation: got %q", got)
	}
}

func TestLoadAgentFromAgentKey(t *testing.T) {
	t.Setenv("CURLIX_AGENT_KEY", "curlix://org-1:tok-abc@enroll.curlix.io:8010?agent_id=agent-1")
	e := LoadAgent()
	if e.GatewayAddr != "enroll.curlix.io:8010" {
		t.Fatalf("expected GatewayAddr from key, got %q", e.GatewayAddr)
	}
	if e.EnrollTarget != "enroll.curlix.io:8010" {
		t.Fatalf("expected EnrollTarget from key, got %q", e.EnrollTarget)
	}
	if e.TenantID != "org-1" {
		t.Fatalf("expected TenantID from key, got %q", e.TenantID)
	}
	if e.AgentID != "agent-1" {
		t.Fatalf("expected AgentID from key, got %q", e.AgentID)
	}
	if e.Token != "tok-abc" {
		t.Fatalf("expected Token from key, got %q", e.Token)
	}
	if e.EnrollToken != "tok-abc" {
		t.Fatalf("expected EnrollToken from key, got %q", e.EnrollToken)
	}
}

func TestLoadAgentDiscreteVarsOverrideAgentKey(t *testing.T) {
	t.Setenv("CURLIX_AGENT_KEY", "curlix://org-1:tok-abc@gw.example.com")
	t.Setenv("CURLIX_AGENT_ORG_ID", "org-explicit")
	t.Setenv("CURLIX_AGENT_GATEWAY", "explicit-gw:9999")
	e := LoadAgent()
	if e.TenantID != "org-explicit" {
		t.Fatalf("expected explicit CURLIX_AGENT_ORG_ID to win, got %q", e.TenantID)
	}
	if e.GatewayAddr != "explicit-gw:9999" {
		t.Fatalf("expected explicit CURLIX_AGENT_GATEWAY to win, got %q", e.GatewayAddr)
	}
}

// CURLIX_AGENT_GATEWAY is also LoadNativeProxy's own env var for the *wire proxy's* target. A deployment
// with both CURLIX_AGENT_KEY (this agent's call-home target) and a co-located wire proxy
// (CURLIX_AGENT_GATEWAY pointed at a distinct wire NLB) must not have the wire proxy's address
// silently win here — the agent would dial the wrong host and fail TLS verification against the
// agent CA. Regression for a real bug: before this fix, GatewayAddr's fallback chain checked
// CURLIX_AGENT_GATEWAY before the key-derived host, so this exact combination broke call-home.
func TestLoadAgentAgentKeyWinsOverSharedNativeProxyGatewayVar(t *testing.T) {
	t.Setenv("CURLIX_AGENT_KEY", "curlix://org-1:tok-abc@gw.example.com")
	t.Setenv("CURLIX_AGENT_NATIVE_GATEWAY", "wire.example.com:8010")
	e := LoadAgent()
	if e.GatewayAddr != "gw.example.com:8010" {
		t.Fatalf("expected key-derived GatewayAddr to win over shared CURLIX_AGENT_GATEWAY, got %q", e.GatewayAddr)
	}
	if e.NativeProxy.GatewayAddr != "wire.example.com:8010" {
		t.Fatalf("expected wire proxy's own GatewayAddr from CURLIX_AGENT_NATIVE_GATEWAY, got %q", e.NativeProxy.GatewayAddr)
	}
}

func TestLoadAgentCABundleFromAgentKey(t *testing.T) {
	pem := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(pem))
	t.Setenv("CURLIX_AGENT_KEY", "curlix://org-1:tok-abc@gw.example.com?ca="+encoded)
	e := LoadAgent()
	if string(e.CABundle) != pem {
		t.Fatalf("expected CABundle from key, got %q", string(e.CABundle))
	}
}

func TestLoadAgentDiscreteCABundleOverridesAgentKey(t *testing.T) {
	pem := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(pem))
	t.Setenv("CURLIX_AGENT_KEY", "curlix://org-1:tok-abc@gw.example.com?ca="+encoded)
	t.Setenv("CURLIX_AGENT_CA_BUNDLE_PEM", "explicit-pem")
	e := LoadAgent()
	if string(e.CABundle) != "explicit-pem" {
		t.Fatalf("expected explicit CURLIX_AGENT_CA_BUNDLE_PEM to win, got %q", string(e.CABundle))
	}
}

func TestLoadAgentInvalidAgentKeyIgnoredNotFatal(t *testing.T) {
	t.Setenv("CURLIX_AGENT_KEY", "not-a-valid-dsn")
	e := LoadAgent()
	if e.GatewayAddr != "" || e.TenantID != "" {
		t.Fatalf("expected empty agent config on invalid key, got %+v", e)
	}
}

// TestBareBearerToken is the regression test for a bug discovered live: CURLIX_AGENT_KEY/
// CURLIX_AGENT_TOKEN set to the same curlix://org:token@host?... DSN documented for CURLIX_AGENT_KEY
// (org/agent-id/CA derivation convenience) was presented verbatim as the bearer credential to
// gateway.ServeAgent's AgentAuthVerifier and the pii-overlay poll, which hash and compare just the
// token — the whole DSN can never match what was minted, so every bearer-mode registration failed
// "unauthorized" even with a fresh, valid agentKey.
func TestBareBearerToken(t *testing.T) {
	if got := bareBearerToken("curlix://org-1:tok-abc@gw.example.com?agent_id=agent-1"); got != "tok-abc" {
		t.Fatalf("expected the DSN's embedded token, got %q", got)
	}
	if got := bareBearerToken("a-bare-opaque-token"); got != "a-bare-opaque-token" {
		t.Fatalf("expected a non-DSN value to pass through unchanged, got %q", got)
	}
	if got := bareBearerToken(""); got != "" {
		t.Fatalf("expected empty to pass through unchanged, got %q", got)
	}
}

func TestLoadNativeProxyAgentKeyDSNExtractsBareToken(t *testing.T) {
	t.Setenv("CURLIX_AGENT_KEY", "curlix://org-1:tok-abc@gw.example.com?agent_id=agent-1")
	a := LoadNativeProxy()
	if a.AgentKey != "tok-abc" {
		t.Fatalf("expected AgentKey to be the DSN's bare token, got %q", a.AgentKey)
	}
}

func TestLoadAgentAgentKeyDSNExtractsBareToken(t *testing.T) {
	t.Setenv("CURLIX_AGENT_KEY", "curlix://org-1:tok-abc@gw.example.com?agent_id=agent-1")
	e := LoadAgent()
	if e.AgentKey != "tok-abc" || e.Token != "tok-abc" {
		t.Fatalf("expected AgentKey/Token to be the DSN's bare token, got AgentKey=%q Token=%q", e.AgentKey, e.Token)
	}
}
