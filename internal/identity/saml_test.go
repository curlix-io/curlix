package identity

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var samlNow = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func selfSigned(t *testing.T, key crypto.Signer) (string, *x509.Certificate) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "idp.example.com"},
		NotBefore:    samlNow.Add(-time.Hour),
		NotAfter:     samlNow.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), cert
}

type samlFixture struct {
	key     *rsa.PrivateKey
	certPEM string
	cert    *x509.Certificate
	cfg     SAMLConfig
}

func newSAMLFixture(t *testing.T) *samlFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, cert := selfSigned(t, key)
	return &samlFixture{key: key, certPEM: certPEM, cert: cert, cfg: SAMLConfig{
		EntityID: "https://app.example.com/saml", ACSURL: "https://app.example.com/saml/acs",
		IdPEntityID: "https://idp.example.com", IdPSSOURL: "https://idp.example.com/sso",
		IdPCertPEM: certPEM, Groups: []string{"admins"},
	}}
}

func (f *samlFixture) provider(t *testing.T) *SAMLProvider {
	t.Helper()
	p, err := NewSAMLProvider(f.cfg, func() time.Time { return samlNow })
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// response builds a signed SAMLResponse. The assertion and SignedInfo
// strings below are written in exclusive-canonical form by hand, so the
// digest/signature are computed over known bytes, not over the output
// of the code under test.
func (f *samlFixture) response(mut func(map[string]string)) string {
	v := map[string]string{
		"assertionID": "_a1", "responseID": "_r1", "issuer": "https://idp.example.com",
		"subject": "user-123", "recipient": "https://app.example.com/saml/acs",
		"audience": "https://app.example.com/saml", "destination": "https://app.example.com/saml/acs",
		"notBefore": "2026-12-27T11:55:00Z", "notOnOrAfter": "2026-12-27T12:05:00Z",
		"confirmExpiry": "2026-12-27T12:05:00Z", "status": statusSuccess,
		"inResponseTo": "_req1", "group": "admins", "groupAttr": "groups",
		"digestAlg": "http://www.w3.org/2001/04/xmlenc#sha256",
		"sigAlg":    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
		"canonAlg":  excC14N, "keyInfoCert": base64.StdEncoding.EncodeToString(f.cert.Raw),
		"extraAttrs": "", "conditions": "", "subjectExtra": "",
	}
	if mut != nil {
		mut(v)
	}
	assertionBody := `<saml:Issuer>` + v["issuer"] + `</saml:Issuer>` +
		`<saml:Subject><saml:NameID>` + v["subject"] + `</saml:NameID>` +
		`<saml:SubjectConfirmation Method="` + bearerConfirm + `"><saml:SubjectConfirmationData InResponseTo="` + v["inResponseTo"] + `" NotOnOrAfter="` + v["confirmExpiry"] + `" Recipient="` + v["recipient"] + `"></saml:SubjectConfirmationData></saml:SubjectConfirmation>` + v["subjectExtra"] + `</saml:Subject>` +
		`<saml:Conditions NotBefore="` + v["notBefore"] + `" NotOnOrAfter="` + v["notOnOrAfter"] + `"><saml:AudienceRestriction><saml:Audience>` + v["audience"] + `</saml:Audience></saml:AudienceRestriction>` + v["conditions"] + `</saml:Conditions>` +
		`<saml:AttributeStatement><saml:Attribute Name="` + v["groupAttr"] + `"><saml:AttributeValue>` + v["group"] + `</saml:AttributeValue></saml:Attribute>` +
		`<saml:Attribute Name="email"><saml:AttributeValue>person@example.com</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>`
	if v["body"] != "" {
		assertionBody = v["body"]
	}
	assertionOpen := `<saml:Assertion xmlns:saml="` + samlAssertionNS + `" ID="` + v["assertionID"] + `" IssueInstant="2026-12-27T12:00:00Z" Version="2.0"` + v["extraAttrs"] + `>`
	canonicalAssertion := assertionOpen + assertionBody + `</saml:Assertion>`
	digest := sha256.Sum256([]byte(canonicalAssertion))
	if v["digest"] != "" {
		digest = sha256.Sum256([]byte(v["digest"]))
	}
	signedInfo := `<ds:SignedInfo xmlns:ds="` + xmlDSigNS + `"><ds:CanonicalizationMethod Algorithm="` + v["canonAlg"] + `"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="` + v["sigAlg"] + `"></ds:SignatureMethod><ds:Reference URI="#` + v["assertionID"] + `"><ds:Transforms><ds:Transform Algorithm="` + envelopedSig + `"></ds:Transform><ds:Transform Algorithm="` + excC14N + `"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="` + v["digestAlg"] + `"></ds:DigestMethod><ds:DigestValue>` + base64.StdEncoding.EncodeToString(digest[:]) + `</ds:DigestValue></ds:Reference></ds:SignedInfo>`
	sigHash := sha256.Sum256([]byte(signedInfo))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sigHash[:])
	if err != nil {
		panic(err)
	}
	if v["sigValue"] != "" {
		sig = []byte(v["sigValue"])
	}
	keyInfo := ""
	if v["keyInfoCert"] != "" {
		keyInfo = `<ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + v["keyInfoCert"] + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`
	}
	signature := `<ds:Signature xmlns:ds="` + xmlDSigNS + `">` + strings.Replace(signedInfo, ` xmlns:ds="`+xmlDSigNS+`"`, "", 1) +
		`<ds:SignatureValue>` + base64.StdEncoding.EncodeToString(sig) + `</ds:SignatureValue>` + keyInfo + `</ds:Signature>`
	// Insert signature after Issuer, as IdPs do.
	issuerEnd := strings.Index(assertionBody, "</saml:Issuer>") + len("</saml:Issuer>")
	signedAssertion := assertionOpen + assertionBody[:issuerEnd] + signature + assertionBody[issuerEnd:] + `</saml:Assertion>`
	if v["unsigned"] == "1" {
		signedAssertion = canonicalAssertion
	}
	resp := `<?xml version="1.0" encoding="UTF-8"?>` +
		`<samlp:Response xmlns:samlp="` + samlProtocolNS + `" xmlns:saml="` + samlAssertionNS + `" ID="` + v["responseID"] + `" Version="2.0" IssueInstant="2026-12-27T12:00:00Z" Destination="` + v["destination"] + `" InResponseTo="` + v["inResponseTo"] + `">` +
		`<saml:Issuer>` + v["issuer"] + `</saml:Issuer>` +
		`<samlp:Status><samlp:StatusCode Value="` + v["status"] + `"/></samlp:Status>` +
		signedAssertion + `</samlp:Response>`
	if v["raw"] != "" {
		resp = v["raw"]
	}
	return base64.StdEncoding.EncodeToString([]byte(resp))
}

func TestSAMLValidateResponseOK(t *testing.T) {
	f := newSAMLFixture(t)
	p := f.provider(t)
	session, err := p.ValidateResponse(f.response(nil), "_req1")
	if err != nil {
		t.Fatal(err)
	}
	if session.Identity.Subject != "user-123" || len(session.Identity.Groups) != 1 || session.Identity.Groups[0] != "admins" {
		t.Fatalf("session = %+v", session)
	}
	if session.Identity.Email != "" {
		t.Fatalf("email attribute must not be surfaced: %+v", session.Identity)
	}
	// Replay of the same assertion is rejected.
	if _, err := p.ValidateResponse(f.response(nil), "_req1"); err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("replay err = %v", err)
	}
}

func TestSAMLValidateResponseRejects(t *testing.T) {
	cases := []struct {
		name string
		mut  func(map[string]string)
		req  string
	}{
		{"wrong issuer", func(v map[string]string) { v["issuer"] = "https://evil.example.com" }, "_req1"},
		{"wrong audience", func(v map[string]string) { v["audience"] = "https://other.example.com" }, "_req1"},
		{"wrong recipient", func(v map[string]string) { v["recipient"] = "https://evil.example.com/acs" }, "_req1"},
		{"wrong destination", func(v map[string]string) { v["destination"] = "https://evil.example.com/acs" }, "_req1"},
		{"expired", func(v map[string]string) { v["notOnOrAfter"] = "2026-12-27T11:00:00Z" }, "_req1"},
		{"not yet valid", func(v map[string]string) { v["notBefore"] = "2026-12-27T13:00:00Z" }, "_req1"},
		{"confirmation expired", func(v map[string]string) { v["confirmExpiry"] = "2026-12-27T11:00:00Z" }, "_req1"},
		{"bad status", func(v map[string]string) { v["status"] = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed" }, "_req1"},
		{"wrong group", func(v map[string]string) { v["group"] = "viewers" }, "_req1"},
		{"tampered digest", func(v map[string]string) { v["digest"] = "tampered" }, "_req1"},
		{"bad signature", func(v map[string]string) { v["sigValue"] = "not-a-signature" }, "_req1"},
		{"unsigned", func(v map[string]string) { v["unsigned"] = "1" }, "_req1"},
		{"sha1 digest", func(v map[string]string) { v["digestAlg"] = "http://www.w3.org/2000/09/xmldsig#sha1" }, "_req1"},
		{"sha1 signature", func(v map[string]string) { v["sigAlg"] = "http://www.w3.org/2000/09/xmldsig#rsa-sha1" }, "_req1"},
		{"wrong cert in keyinfo", func(v map[string]string) {
			v["keyInfoCert"] = base64.StdEncoding.EncodeToString([]byte("other-cert"))
		}, "_req1"},
		{"inResponseTo mismatch", nil, "_other"},
		{"empty subject", func(v map[string]string) { v["subject"] = "" }, "_req1"},
	}
	f := newSAMLFixture(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.provider(t).ValidateResponse(f.response(tc.mut), tc.req); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
	p := f.provider(t)
	if _, err := p.ValidateResponse("!!!not-base64!!!", ""); err == nil {
		t.Fatal("expected base64 rejection")
	}
	if _, err := p.ValidateResponse(base64.StdEncoding.EncodeToString([]byte("<html/>")), ""); err == nil {
		t.Fatal("expected non-SAML rejection")
	}
	doctype := base64.StdEncoding.EncodeToString([]byte(`<!DOCTYPE x [<!ENTITY e "x">]><samlp:Response xmlns:samlp="` + samlProtocolNS + `"/>`))
	if _, err := p.ValidateResponse(doctype, ""); err == nil {
		t.Fatal("expected DOCTYPE rejection")
	}
	big := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), (1<<20)+1))
	if _, err := p.ValidateResponse(big, ""); err == nil {
		t.Fatal("expected size rejection")
	}
}

func TestSAMLConfigValidate(t *testing.T) {
	f := newSAMLFixture(t)
	if err := f.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []func(*SAMLConfig){
		func(c *SAMLConfig) { c.EntityID = "" },
		func(c *SAMLConfig) { c.IdPEntityID = "" },
		func(c *SAMLConfig) { c.ACSURL = "http://app.example.com/acs" },
		func(c *SAMLConfig) { c.IdPSSOURL = "not a url" },
		func(c *SAMLConfig) { c.IdPCertPEM = "" },
		func(c *SAMLConfig) { c.IdPCertFile = "/tmp/x.pem" },
		func(c *SAMLConfig) { c.IdPCertPEM = "not pem" },
		func(c *SAMLConfig) { c.SPCertFile = "/tmp/x.pem"; c.SPCertPEM = "x" },
		func(c *SAMLConfig) { c.SPCertPEM = "not pem" },
		func(c *SAMLConfig) { c.IdPCertPEM = ""; c.IdPCertFile = "/nonexistent/idp.pem" },
	}
	for i, mut := range bad {
		cfg := f.cfg
		mut(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Fatalf("case %d: expected error", i)
		}
		if _, err := NewSAMLProvider(cfg, nil); err == nil {
			t.Fatalf("case %d: expected provider error", i)
		}
	}
	// http allowed only with the dev flag; cert from file; SP cert in metadata.
	dir := t.TempDir()
	certPath := filepath.Join(dir, "idp.pem")
	if err := os.WriteFile(certPath, []byte(f.certPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := f.cfg
	cfg.IdPCertPEM, cfg.IdPCertFile = "", certPath
	cfg.SPCertPEM = f.certPEM
	cfg.ACSURL = "http://localhost:8080/saml/acs"
	cfg.AllowInsecureHTTP = true
	p, err := NewSAMLProvider(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	metadata := string(p.Metadata())
	for _, want := range []string{"EntityDescriptor", "WantAssertionsSigned=\"true\"", "AssertionConsumerService", "KeyDescriptor", cfg.EntityID, cfg.ACSURL} {
		if !strings.Contains(metadata, want) {
			t.Fatalf("metadata missing %q:\n%s", want, metadata)
		}
	}
	// Ed25519 IdP certs are rejected (unsupported key type).
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	edPEM, _ := selfSigned(t, edKey)
	cfg2 := f.cfg
	cfg2.IdPCertPEM = edPEM
	if err := cfg2.Validate(); err == nil {
		t.Fatal("expected unsupported key rejection")
	}
}

func TestSAMLLoginURL(t *testing.T) {
	f := newSAMLFixture(t)
	p := f.provider(t)
	rawURL, id, err := p.LoginURL("state-1")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host != "idp.example.com" || u.Query().Get("RelayState") != "state-1" {
		t.Fatalf("login url = %s err=%v", rawURL, err)
	}
	deflated, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	xmlBytes, err := io.ReadAll(flate.NewReader(bytes.NewReader(deflated)))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"AuthnRequest", id, f.cfg.EntityID, f.cfg.ACSURL, redirectBinding} {
		if !strings.Contains(string(xmlBytes), want) {
			t.Fatalf("authn request missing %q: %s", want, xmlBytes)
		}
	}
	// No relay state, and random-source failure.
	if _, _, err := p.LoginURL(""); err != nil {
		t.Fatal(err)
	}
	old := randRead
	randRead = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	defer func() { randRead = old }()
	if _, _, err := p.LoginURL(""); err == nil {
		t.Fatal("expected entropy error")
	}
}

func TestSAMLECDSAAndResponseSignature(t *testing.T) {
	// ECDSA verify path + hash variants, exercised directly.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("signed-info")
	for alg, hashAlg := range map[string]crypto.Hash{
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": crypto.SHA256,
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": crypto.SHA384,
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": crypto.SHA512,
	} {
		sum := hashBytes(hashAlg, msg)
		r, s, err := ecdsa.Sign(rand.Reader, ecKey, sum)
		if err != nil {
			t.Fatal(err)
		}
		size := (ecKey.Curve.Params().BitSize + 7) / 8
		sig := append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...)
		if err := verifyXMLSignature(alg, ecKey.Public(), msg, sig); err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		tampered := append([]byte{}, sig...)
		tampered[0] ^= 0xff
		if err := verifyXMLSignature(alg, ecKey.Public(), msg, tampered); err == nil {
			t.Fatalf("%s: expected tampered-signature rejection", alg)
		}
		if err := verifyXMLSignature(alg, ecKey.Public(), msg, sig[:len(sig)-1]); err == nil {
			t.Fatalf("%s: expected odd-length rejection", alg)
		}
	}
	// RSA hash variants + wrong key type.
	f := newSAMLFixture(t)
	for alg, hashAlg := range map[string]crypto.Hash{
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384": crypto.SHA384,
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512": crypto.SHA512,
	} {
		sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, hashAlg, hashBytes(hashAlg, msg))
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyXMLSignature(alg, f.key.Public(), msg, sig); err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if err := verifyXMLSignature(alg, ecKey.Public(), msg, sig); err == nil {
			t.Fatalf("%s: expected key-type rejection", alg)
		}
	}
	if err := verifyXMLSignature("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", f.key.Public(), msg, []byte{1, 2}); err == nil {
		t.Fatal("expected ECDSA key-type rejection")
	}
	if err := verifyXMLSignature("http://www.w3.org/2000/09/xmldsig#dsa-sha1", f.key.Public(), msg, nil); err == nil {
		t.Fatal("expected unsupported alg rejection")
	}
	for alg, want := range map[string]crypto.Hash{
		"http://www.w3.org/2001/04/xmldsig-more#sha384": crypto.SHA384,
		"http://www.w3.org/2001/04/xmlenc#sha512":       crypto.SHA512,
	} {
		got, err := digestHash(alg)
		if err != nil || got != want {
			t.Fatalf("digestHash(%s) = %v %v", alg, got, err)
		}
	}
}

func TestXMLParserAndCanonicalize(t *testing.T) {
	// Attribute sorting, namespace utilization, entity/CDATA handling,
	// and escaping in canonical form.
	doc := `<a:Root xmlns:a="urn:a" xmlns:b="urn:b" xmlns="urn:default" b:z="1" a:y="2" plain="&quot;&amp;&#x9;">text &lt;&gt;<![CDATA[raw <>&]]><Child xmlns="">kid</Child><!--gone--><?pi data?></a:Root>`
	root, err := parseXML([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	canon := string(canonicalize(root, nil, nil))
	want := `<a:Root xmlns:a="urn:a" xmlns:b="urn:b" plain="&quot;&amp;&#x9;" a:y="2" b:z="1">text &lt;&gt;raw &lt;&gt;&amp;<Child xmlns="">kid</Child></a:Root>`
	if canon != want {
		t.Fatalf("canon =\n%s\nwant\n%s", canon, want)
	}
	// InclusiveNamespaces pulls an unused prefix into the output.
	canon = string(canonicalize(root, nil, []string{"b", "#default"}))
	if !strings.Contains(canon, `xmlns="urn:default"`) {
		t.Fatalf("inclusive canon = %s", canon)
	}
	for _, bad := range []string{
		``, `text`, `<a>`, `<a></b>`, `<a/><b/>`, `<a b></a>`, `<a b=1></a>`,
		`<a b="1" b="2"/>`, `<a>&nope;</a>`, `<a>&amp</a>`, `<a>&#xZZ;</a>`,
		`<a>&#ZZ;</a>`, `<!-- open`, `<?pi`, `<a><![CDATA[open</a>`, `</a>`,
		`<a / >`, `< a/>`, `<a b="unterminated>`, `<![CDATA[x]]>`, `<!ENTITY x>`,
		`<a>&#65;</a><b/>`,
	} {
		if _, err := parseXML([]byte(bad)); err == nil {
			t.Fatalf("parseXML(%q): expected error", bad)
		}
	}
	// Character references decode.
	node, err := parseXML([]byte(`<a>&#65;&#x42;&apos;</a>`))
	if err != nil || node.text() != "AB'" {
		t.Fatalf("entities: %q %v", node.text(), err)
	}
}

func TestSAMLHTTPErrorShape(t *testing.T) {
	rec := httptest.NewRecorder()
	samlHTTPError(rec)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "saml validation failed") {
		t.Fatalf("rec = %d %s", rec.Code, rec.Body.String())
	}
}
