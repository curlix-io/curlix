package identity

import (
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// decode/re-encode helpers for structural mutations of a signed fixture.
func mutateResponse(t *testing.T, encoded string, mut func(string) string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString([]byte(mut(string(raw))))
}

func TestSAMLStructuralRejects(t *testing.T) {
	f := newSAMLFixture(t)
	valid := f.response(nil)
	cases := map[string]func(string) string{
		"missing status": func(s string) string {
			i := strings.Index(s, "<samlp:Status>")
			j := strings.Index(s, "</samlp:Status>") + len("</samlp:Status>")
			return s[:i] + s[j:]
		},
		"no assertion": func(s string) string {
			i := strings.Index(s, "<saml:Assertion")
			j := strings.Index(s, "</saml:Assertion>") + len("</saml:Assertion>")
			return s[:i] + s[j:]
		},
		"two assertions": func(s string) string {
			i := strings.Index(s, "<saml:Assertion")
			j := strings.Index(s, "</saml:Assertion>") + len("</saml:Assertion>")
			return s[:j] + s[i:j] + s[j:]
		},
		"signature in status": func(s string) string {
			i := strings.Index(s, "<ds:Signature")
			j := strings.Index(s, "</ds:Signature>") + len("</ds:Signature>")
			sig := s[i:j]
			s = s[:i] + s[j:]
			k := strings.Index(s, "</samlp:Status>")
			return s[:k] + sig + s[k:]
		},
		"missing signedinfo": func(s string) string {
			i := strings.Index(s, "<ds:SignedInfo>")
			j := strings.Index(s, "</ds:SignedInfo>") + len("</ds:SignedInfo>")
			return s[:i] + s[j:]
		},
		"bad canon method": func(s string) string {
			return strings.Replace(s, excC14N+`"></ds:CanonicalizationMethod>`,
				`http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></ds:CanonicalizationMethod>`, 1)
		},
		"missing signature method": func(s string) string {
			i := strings.Index(s, "<ds:SignatureMethod")
			j := strings.Index(s, "</ds:SignatureMethod>") + len("</ds:SignatureMethod>")
			return s[:i] + s[j:]
		},
		"two references": func(s string) string {
			i := strings.Index(s, "<ds:Reference")
			j := strings.Index(s, "</ds:Reference>") + len("</ds:Reference>")
			return s[:j] + s[i:j] + s[j:]
		},
		"bad reference uri": func(s string) string {
			return strings.Replace(s, `URI="#_a1"`, `URI="https://idp.example.com/a1"`, 1)
		},
		"unknown reference": func(s string) string {
			return strings.Replace(s, `URI="#_a1"`, `URI="#_nope"`, 1)
		},
		"reference to response": func(s string) string {
			return strings.Replace(s, `URI="#_a1"`, `URI="#_r1"`, 1)
		},
		"missing transforms": func(s string) string {
			i := strings.Index(s, "<ds:Transforms>")
			j := strings.Index(s, "</ds:Transforms>") + len("</ds:Transforms>")
			return s[:i] + s[j:]
		},
		"unsupported transform": func(s string) string {
			return strings.Replace(s, envelopedSig, "http://www.w3.org/TR/1999/REC-xpath-19991116", 1)
		},
		"missing enveloped transform": func(s string) string {
			return strings.Replace(s, `<ds:Transform Algorithm="`+envelopedSig+`"></ds:Transform>`, "", 1)
		},
		"inclusive namespaces transform": func(s string) string {
			return strings.Replace(s, `<ds:Transform Algorithm="`+excC14N+`"></ds:Transform>`,
				`<ds:Transform Algorithm="`+excC14N+`"><ec:InclusiveNamespaces xmlns:ec="`+excC14N+`" PrefixList="saml"/></ds:Transform>`, 1)
		},
		"missing digest method": func(s string) string {
			i := strings.Index(s, "<ds:DigestMethod")
			j := strings.Index(s, "</ds:DigestMethod>") + len("</ds:DigestMethod>")
			return s[:i] + s[j:]
		},
		"bad digest encoding": func(s string) string {
			i := strings.Index(s, "<ds:DigestValue>") + len("<ds:DigestValue>")
			j := strings.Index(s, "</ds:DigestValue>")
			return s[:i] + "!!!" + s[j:]
		},
		"bad signature encoding": func(s string) string {
			i := strings.Index(s, "<ds:SignatureValue>") + len("<ds:SignatureValue>")
			j := strings.Index(s, "</ds:SignatureValue>")
			return s[:i] + "!!!" + s[j:]
		},
		"malformed xml": func(s string) string { return s[:len(s)-20] },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := f.provider(t).ValidateResponse(mutateResponse(t, valid, mut), "_req1"); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
	// Response-level Issuer absent: assertion Issuer still required+checked.
	noRespIssuer := mutateResponse(t, valid, func(s string) string {
		return strings.Replace(s, "<saml:Issuer>https://idp.example.com</saml:Issuer>", "", 1)
	})
	if _, err := f.provider(t).ValidateResponse(noRespIssuer, "_req1"); err != nil {
		t.Fatalf("no response issuer: %v", err)
	}
	// KeyInfo without a certificate: pinned cert still verifies.
	noCert := mutateResponse(t, valid, func(s string) string {
		i := strings.Index(s, "<ds:X509Certificate>")
		j := strings.Index(s, "</ds:X509Certificate>") + len("</ds:X509Certificate>")
		return s[:i] + s[j:]
	})
	if _, err := f.provider(t).ValidateResponse(noCert, "_req1"); err != nil {
		t.Fatalf("keyinfo without cert: %v", err)
	}
	// InclusiveNamespaces on the canonicalization method (rejected at
	// signature check, but the prefix list is parsed).
	inclusiveCanon := mutateResponse(t, valid, func(s string) string {
		return strings.Replace(s, `<ds:CanonicalizationMethod Algorithm="`+excC14N+`"></ds:CanonicalizationMethod>`,
			`<ds:CanonicalizationMethod Algorithm="`+excC14N+`"><ec:InclusiveNamespaces xmlns:ec="`+excC14N+`" PrefixList="ds"/></ds:CanonicalizationMethod>`, 1)
	})
	if _, err := f.provider(t).ValidateResponse(inclusiveCanon, "_req1"); err == nil {
		t.Fatal("expected signature rejection")
	}
	if got := inclusiveFor(nil, mustParse(t, `<ds:CanonicalizationMethod xmlns:ds="`+xmlDSigNS+`" Algorithm="`+excC14N+`"><ec:InclusiveNamespaces xmlns:ec="`+excC14N+`" PrefixList="ds saml"/></ds:CanonicalizationMethod>`)); len(got) != 2 {
		t.Fatalf("inclusiveFor = %v", got)
	}
}

func mustParse(t *testing.T, doc string) *xmlNode {
	t.Helper()
	n, err := parseXML([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

const (
	issuerXML    = `<saml:Issuer>https://idp.example.com</saml:Issuer>`
	subjectXML   = `<saml:Subject><saml:NameID>user-123</saml:NameID><saml:SubjectConfirmation Method="` + bearerConfirm + `"><saml:SubjectConfirmationData InResponseTo="_req1" NotOnOrAfter="2026-12-27T12:05:00Z" Recipient="https://app.example.com/saml/acs"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>`
	conditionXML = `<saml:Conditions NotBefore="2026-12-27T11:55:00Z" NotOnOrAfter="2026-12-27T12:05:00Z"><saml:AudienceRestriction><saml:Audience>https://app.example.com/saml</saml:Audience></saml:AudienceRestriction></saml:Conditions>`
	attrXML      = `<saml:AttributeStatement><saml:Attribute Name="groups"><saml:AttributeValue>admins</saml:AttributeValue><saml:AttributeValue></saml:AttributeValue></saml:Attribute></saml:AttributeStatement>`
)

func TestSAMLAssertionBodyRejects(t *testing.T) {
	f := newSAMLFixture(t)
	bodies := map[string]string{
		"assertion issuer mismatch":          `<saml:Issuer>https://evil.example.com</saml:Issuer>` + subjectXML + conditionXML + attrXML,
		"missing subject":                    issuerXML + conditionXML + attrXML,
		"missing nameid":                     issuerXML + `<saml:Subject><saml:SubjectConfirmation Method="` + bearerConfirm + `"><saml:SubjectConfirmationData NotOnOrAfter="2026-12-27T12:05:00Z" Recipient="https://app.example.com/saml/acs"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>` + conditionXML + attrXML,
		"non-bearer only":                    issuerXML + `<saml:Subject><saml:NameID>user-123</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"></saml:SubjectConfirmation></saml:Subject>` + conditionXML + attrXML,
		"bearer without data":                issuerXML + `<saml:Subject><saml:NameID>user-123</saml:NameID><saml:SubjectConfirmation Method="` + bearerConfirm + `"></saml:SubjectConfirmation></saml:Subject>` + conditionXML + attrXML,
		"confirmation inResponseTo mismatch": issuerXML + strings.Replace(subjectXML, `InResponseTo="_req1"`, `InResponseTo="_other"`, 1) + conditionXML + attrXML,
		"missing conditions":                 issuerXML + subjectXML + attrXML,
		"conditions empty expiry":            issuerXML + subjectXML + `<saml:Conditions><saml:AudienceRestriction><saml:Audience>https://app.example.com/saml</saml:Audience></saml:AudienceRestriction></saml:Conditions>` + attrXML,
		"conditions bad notbefore":           issuerXML + subjectXML + strings.Replace(conditionXML, "2026-12-27T11:55:00Z", "soon", 1) + attrXML,
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			encoded := f.response(func(v map[string]string) { v["body"] = body })
			if _, err := f.provider(t).ValidateResponse(encoded, "_req1"); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
	// Conditions expiry earlier than confirmation expiry wins; empty
	// attribute values are skipped; FriendlyName group attribute works.
	early := f.response(func(v map[string]string) {
		v["body"] = issuerXML + subjectXML +
			strings.Replace(conditionXML, "2026-12-27T12:05:00Z", "2026-12-27T12:03:00Z", 1) + attrXML
	})
	session, err := f.provider(t).ValidateResponse(early, "_req1")
	if err != nil || !session.ExpiresAt.Equal(time.Date(2026, 12, 27, 12, 3, 0, 0, time.UTC)) {
		t.Fatalf("early expiry session = %+v %v", session, err)
	}
	friendly := f.response(func(v map[string]string) {
		v["body"] = issuerXML + subjectXML + conditionXML +
			`<saml:AttributeStatement><saml:Attribute FriendlyName="groups" Name="urn:example:groups"><saml:AttributeValue>admins</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>`
	})
	if _, err := f.provider(t).ValidateResponse(friendly, "_req1"); err != nil {
		t.Fatalf("friendly name groups: %v", err)
	}
	// No AttributeStatement + no required groups: login still works.
	cfg := f.cfg
	cfg.Groups = nil
	p, err := NewSAMLProvider(cfg, func() time.Time { return samlNow })
	if err != nil {
		t.Fatal(err)
	}
	noAttrs := f.response(func(v map[string]string) { v["body"] = issuerXML + subjectXML + conditionXML })
	if _, err := p.ValidateResponse(noAttrs, "_req1"); err != nil {
		t.Fatalf("no attributes: %v", err)
	}
	// Replay cache evicts expired entries.
	now := samlNow
	p2, err := NewSAMLProvider(f.cfg, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p2.ValidateResponse(f.response(nil), "_req1"); err != nil {
		t.Fatal(err)
	}
	now = samlNow.Add(10 * time.Minute)
	later := f.response(func(v map[string]string) {
		v["assertionID"] = "_a9"
		v["notBefore"] = "2026-12-27T12:05:00Z"
		v["notOnOrAfter"] = "2026-12-27T12:20:00Z"
		v["confirmExpiry"] = "2026-12-27T12:20:00Z"
	})
	if _, err := p2.ValidateResponse(later, "_req1"); err != nil {
		t.Fatalf("after eviction: %v", err)
	}
	// Bad PEM block content.
	cfgBad := f.cfg
	cfgBad.IdPCertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-der")}))
	if err := cfgBad.Validate(); err == nil {
		t.Fatal("expected DER rejection")
	}
}

func TestXMLParserCases(t *testing.T) {
	// Nested text, xml:lang attribute, whitespace around root, trailing
	// text, single-quoted attributes, attribute whitespace normalization.
	node := mustParse(t, "  <a xml:lang=\"en\" b='x\ty'>one<b>two</b>three</a>  ")
	if node.text() != "onetwothree" {
		t.Fatalf("text = %q", node.text())
	}
	canon := string(canonicalize(node, nil, nil))
	if !strings.Contains(canon, `xml:lang="en"`) || !strings.Contains(canon, `b="x y"`) {
		t.Fatalf("canon = %s", canon)
	}
	if got := escapeAttr("&<>\"\t\n\r"); got != "&amp;&lt;>&quot;&#x9;&#xA;&#xD;" {
		t.Fatalf("escapeAttr = %q", got)
	}
	if got := escapeText("&<>\r"); got != "&amp;&lt;&gt;&#xD;" {
		t.Fatalf("escapeText = %q", got)
	}
	for _, bad := range []string{
		`<a>text`, `<a b="1"`, `<a =`, `<a b = >`, `<a>&unknown;</a>`,
		`<a`, `<a /x>`, `<a =>`, `<a b`, `<a b=`, `<a b="&bad;"/>`,
		`<a/><![CDATA[x]]>`, "trailing<a/>", `<a/>trailing`,
	} {
		if _, err := parseXML([]byte(bad)); err == nil {
			t.Fatalf("parseXML(%q): expected error", bad)
		}
	}
	// Entity error inside element text.
	if _, err := parseXML([]byte(`<a>&bad;</a>`)); err == nil {
		t.Fatal("expected entity error")
	}
}

func TestSCIMUnauthorizedAndBadJSON(t *testing.T) {
	h := SCIMHandler(SCIMConfig{Token: scimToken}, NewSCIMStore(nil), nil)
	for _, path := range []string{"/scim/v2/Users/x", "/scim/v2/Groups", "/scim/v2/Groups/x", "/scim/v2/ServiceProviderConfig"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s code = %d", path, rec.Code)
		}
	}
	_, user := scimReq(t, h, http.MethodPost, "/scim/v2/Users", `{"userName":"u1"}`)
	uid := user["id"].(string)
	_, group := scimReq(t, h, http.MethodPost, "/scim/v2/Groups", `{"displayName":"g1"}`)
	gid := group["id"].(string)
	for _, tc := range []struct{ method, path string }{
		{http.MethodPut, "/scim/v2/Users/" + uid},
		{http.MethodPatch, "/scim/v2/Users/" + uid},
		{http.MethodPost, "/scim/v2/Groups"},
		{http.MethodPut, "/scim/v2/Groups/" + gid},
		{http.MethodPatch, "/scim/v2/Groups/" + gid},
	} {
		if code, _ := scimReq(t, h, tc.method, tc.path, `{bad`); code != http.StatusBadRequest {
			t.Fatalf("%s %s code = %d", tc.method, tc.path, code)
		}
	}
	// Pagination past the end and invalid params.
	_, list := scimReq(t, h, http.MethodGet, "/scim/v2/Users?startIndex=99&count=5", "")
	if list["itemsPerPage"] != float64(0) || list["totalResults"] != float64(1) {
		t.Fatalf("past-end list = %+v", list)
	}
	_, list = scimReq(t, h, http.MethodGet, "/scim/v2/Users?startIndex=abc&count=-1", "")
	if list["itemsPerPage"] != float64(1) {
		t.Fatalf("invalid-params list = %+v", list)
	}
	scimReq(t, h, http.MethodPost, "/scim/v2/Groups", `{"displayName":"g2"}`)
	if _, list := scimReq(t, h, http.MethodGet, "/scim/v2/Groups", ""); list["totalResults"] != float64(2) {
		t.Fatalf("group list = %+v", list)
	}
	// PUT deactivation audit kind.
	if code, _ := scimReq(t, h, http.MethodPut, "/scim/v2/Users/"+uid, `{"userName":"u1","active":false}`); code != 200 {
		t.Fatalf("put deactivate code = %d", code)
	}
}
