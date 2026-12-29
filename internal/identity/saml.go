package identity

// SAML 2.0 service-provider login, standard library only: SP metadata,
// AuthnRequest redirect binding, and signed-assertion validation for the
// HTTP-POST binding. XML Signature verification implements the subset
// identity providers emit in practice: one enveloped signature over the
// Assertion (or over the Response containing it), exclusive
// canonicalization, SHA-256/384/512 digests, RSA or ECDSA signing keys
// pinned to the configured IdP certificate. Anything outside that subset
// (SHA-1, XPath transforms, unsigned or multiply-signed responses,
// DOCTYPE) is rejected: validation fails closed on every error.

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	samlProtocolNS  = "urn:oasis:names:tc:SAML:2.0:protocol"
	samlAssertionNS = "urn:oasis:names:tc:SAML:2.0:assertion"
	samlMetadataNS  = "urn:oasis:names:tc:SAML:2.0:metadata"
	xmlDSigNS       = "http://www.w3.org/2000/09/xmldsig#"
	excC14N         = "http://www.w3.org/2001/10/xml-exc-c14n#"
	excC14NComments = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
	envelopedSig    = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	postBinding     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	redirectBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	statusSuccess   = "urn:oasis:names:tc:SAML:2.0:status:Success"
	bearerConfirm   = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
)

// SAMLConfig is one SAML identity-provider trust for browser login.
type SAMLConfig struct {
	EntityID    string   `json:"entityId"`              // SP entity ID (audience)
	ACSURL      string   `json:"acsUrl"`                // assertion consumer service URL
	IdPEntityID string   `json:"idpEntityId"`           // expected Issuer
	IdPSSOURL   string   `json:"idpSsoUrl"`             // IdP redirect-binding SSO endpoint
	IdPCertFile string   `json:"idpCertFile,omitempty"` // PEM signing certificate (public)
	IdPCertPEM  string   `json:"idpCertPem,omitempty"`  // same, inline (programmatic use)
	SPCertFile  string   `json:"spCertFile,omitempty"`  // optional, advertised in metadata
	SPCertPEM   string   `json:"spCertPem,omitempty"`
	Groups      []string `json:"groups,omitempty"`         // any-of required groups; empty = any verified subject
	GroupAttr   string   `json:"groupAttribute,omitempty"` // default "groups"
	// AllowInsecureHTTP permits http:// URLs (local development/tests).
	AllowInsecureHTTP bool `json:"allowInsecureHttp,omitempty"`
}

func (c SAMLConfig) checkURL(field, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(c.AllowInsecureHTTP && u.Scheme == "http")) {
		return fmt.Errorf("saml %s %q must be an https URL (http only with allowInsecureHttp)", field, raw)
	}
	return nil
}

func loadCert(file, pemText, field string) (*x509.Certificate, error) {
	raw := []byte(pemText)
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("saml %s: %w", field, err)
		}
		raw = b
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("saml %s: no PEM certificate", field)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("saml %s: %w", field, err)
	}
	return cert, nil
}

// Validate checks the config shape and that the pinned IdP certificate
// parses with a usable signing key; problems are startup errors.
func (c SAMLConfig) Validate() error {
	if strings.TrimSpace(c.EntityID) == "" {
		return errors.New("saml entityId is required")
	}
	if strings.TrimSpace(c.IdPEntityID) == "" {
		return errors.New("saml idpEntityId is required")
	}
	if err := c.checkURL("acsUrl", c.ACSURL); err != nil {
		return err
	}
	if err := c.checkURL("idpSsoUrl", c.IdPSSOURL); err != nil {
		return err
	}
	if (c.IdPCertFile == "") == (c.IdPCertPEM == "") {
		return errors.New("saml: set exactly one of idpCertFile / idpCertPem")
	}
	if c.SPCertFile != "" && c.SPCertPEM != "" {
		return errors.New("saml: set at most one of spCertFile / spCertPem")
	}
	cert, err := loadCert(c.IdPCertFile, c.IdPCertPEM, "idpCert")
	if err != nil {
		return err
	}
	switch cert.PublicKey.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
	default:
		return errors.New("saml idpCert: unsupported public key type (want RSA or ECDSA)")
	}
	if c.SPCertFile != "" || c.SPCertPEM != "" {
		if _, err := loadCert(c.SPCertFile, c.SPCertPEM, "spCert"); err != nil {
			return err
		}
	}
	return nil
}

// SAMLProvider validates assertions for one SAMLConfig and remembers
// assertion IDs until expiry so a captured response cannot be replayed.
type SAMLProvider struct {
	cfg     SAMLConfig
	idpCert *x509.Certificate
	spCert  *x509.Certificate
	now     func() time.Time

	mu   sync.Mutex
	seen map[string]time.Time
}

// NewSAMLProvider builds a provider. now may be nil (time.Now).
func NewSAMLProvider(cfg SAMLConfig, now func() time.Time) (*SAMLProvider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	idpCert, _ := loadCert(cfg.IdPCertFile, cfg.IdPCertPEM, "idpCert") // validated above
	p := &SAMLProvider{cfg: cfg, idpCert: idpCert, now: now, seen: map[string]time.Time{}}
	if p.now == nil {
		p.now = time.Now
	}
	if cfg.SPCertFile != "" || cfg.SPCertPEM != "" {
		p.spCert, _ = loadCert(cfg.SPCertFile, cfg.SPCertPEM, "spCert") // validated above
	}
	return p, nil
}

var xmlEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")

// Metadata renders the SP metadata document an IdP admin imports.
func (p *SAMLProvider) Metadata() []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	fmt.Fprintf(&b, `<md:EntityDescriptor xmlns:md=%q entityID=%q>`, samlMetadataNS, p.cfg.EntityID)
	b.WriteString(`<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">`)
	if p.spCert != nil {
		fmt.Fprintf(&b, `<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds=%q><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`,
			xmlDSigNS, base64.StdEncoding.EncodeToString(p.spCert.Raw))
	}
	b.WriteString(`<md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>`)
	b.WriteString(`<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>`)
	fmt.Fprintf(&b, `<md:AssertionConsumerService Binding=%q Location=%q index="0" isDefault="true"/>`, postBinding, p.cfg.ACSURL)
	b.WriteString(`</md:SPSSODescriptor></md:EntityDescriptor>` + "\n")
	return []byte(b.String())
}

var randRead = rand.Read

func randomID() (string, error) {
	var buf [16]byte
	if _, err := randRead(buf[:]); err != nil {
		return "", err
	}
	return "_" + hex.EncodeToString(buf[:]), nil
}

// LoginURL builds the IdP redirect URL carrying a deflated AuthnRequest.
// It returns the request ID so the caller can bind the response to it
// (InResponseTo) via ValidateResponse.
func (p *SAMLProvider) LoginURL(relayState string) (string, string, error) {
	id, err := randomID()
	if err != nil {
		return "", "", fmt.Errorf("saml: request id: %w", err)
	}
	req := fmt.Sprintf(`<samlp:AuthnRequest xmlns:samlp=%q xmlns:saml=%q ID=%q Version="2.0" IssueInstant=%q Destination=%q ProtocolBinding=%q AssertionConsumerServiceURL=%q><saml:Issuer>%s</saml:Issuer><samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" AllowCreate="true"/></samlp:AuthnRequest>`,
		samlProtocolNS, samlAssertionNS, id, p.now().UTC().Format(time.RFC3339), p.cfg.IdPSSOURL, redirectBinding, p.cfg.ACSURL, xmlEscape.Replace(p.cfg.EntityID))
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.DefaultCompression) // valid level: cannot fail
	_, _ = w.Write([]byte(req))
	_ = w.Close()
	u, _ := url.Parse(p.cfg.IdPSSOURL) // validated
	q := u.Query()
	q.Set("SAMLRequest", base64.StdEncoding.EncodeToString(buf.Bytes()))
	if relayState != "" {
		q.Set("RelayState", relayState)
	}
	u.RawQuery = q.Encode()
	return u.String(), id, nil
}

// SAMLSession is a validated login: identity plus assertion expiry.
type SAMLSession struct {
	Identity  Identity
	ExpiresAt time.Time
}

const samlClockSkew = 2 * time.Minute

// ValidateResponse verifies a base64 SAMLResponse from the ACS POST.
// expectedRequestID, when non-empty, must match InResponseTo. The raw
// response is never logged; errors carry no attribute values.
func (p *SAMLProvider) ValidateResponse(encoded, expectedRequestID string) (SAMLSession, error) {
	return p.validateResponse(encoded, expectedRequestID, false)
}

// validateResponse optionally skips the group requirement so the auth
// server can check assertion groups union SCIM-provisioned groups.
func (p *SAMLProvider) validateResponse(encoded, expectedRequestID string, skipGroupCheck bool) (SAMLSession, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil {
			return SAMLSession{}, errors.New("saml: response is not base64")
		}
	}
	if len(raw) > 1<<20 {
		return SAMLSession{}, errors.New("saml: response too large")
	}
	root, err := parseXML(raw)
	if err != nil {
		return SAMLSession{}, fmt.Errorf("saml: %w", err)
	}
	if root.local() != "Response" || root.nsURI() != samlProtocolNS {
		return SAMLSession{}, errors.New("saml: root element is not a SAML Response")
	}
	if dest := root.attr("Destination"); dest != "" && dest != p.cfg.ACSURL {
		return SAMLSession{}, errors.New("saml: destination mismatch")
	}
	if err := p.checkIssuer(root); err != nil {
		return SAMLSession{}, err
	}
	status := root.child(samlProtocolNS, "Status")
	if status == nil {
		return SAMLSession{}, errors.New("saml: missing Status")
	}
	code := status.child(samlProtocolNS, "StatusCode")
	if code == nil || code.attr("Value") != statusSuccess {
		return SAMLSession{}, errors.New("saml: status is not Success")
	}
	if expectedRequestID != "" {
		if got := root.attr("InResponseTo"); got != expectedRequestID {
			return SAMLSession{}, errors.New("saml: InResponseTo mismatch")
		}
	}
	assertions := root.childrenMatching(samlAssertionNS, "Assertion")
	if len(assertions) != 1 {
		return SAMLSession{}, errors.New("saml: response must carry exactly one Assertion")
	}
	assertion := assertions[0]
	if err := p.verifySignature(root, assertion); err != nil {
		return SAMLSession{}, err
	}
	return p.validateAssertion(assertion, expectedRequestID, skipGroupCheck)
}

func (p *SAMLProvider) checkIssuer(parent *xmlNode) error {
	issuer := parent.child(samlAssertionNS, "Issuer")
	if issuer == nil {
		return nil // assertion Issuer is checked separately and required
	}
	if strings.TrimSpace(issuer.text()) != p.cfg.IdPEntityID {
		return errors.New("saml: issuer mismatch")
	}
	return nil
}

func (p *SAMLProvider) validateAssertion(a *xmlNode, expectedRequestID string, skipGroupCheck bool) (SAMLSession, error) {
	now := p.now()
	issuer := a.child(samlAssertionNS, "Issuer")
	if issuer == nil || strings.TrimSpace(issuer.text()) != p.cfg.IdPEntityID {
		return SAMLSession{}, errors.New("saml: assertion issuer mismatch")
	}
	subject := a.child(samlAssertionNS, "Subject")
	if subject == nil {
		return SAMLSession{}, errors.New("saml: missing Subject")
	}
	nameID := subject.child(samlAssertionNS, "NameID")
	if nameID == nil || strings.TrimSpace(nameID.text()) == "" {
		return SAMLSession{}, errors.New("saml: missing NameID")
	}
	confirmations := subject.childrenMatching(samlAssertionNS, "SubjectConfirmation")
	confirmed := false
	var expires time.Time
	for _, c := range confirmations {
		if c.attr("Method") != bearerConfirm {
			continue
		}
		data := c.child(samlAssertionNS, "SubjectConfirmationData")
		if data == nil {
			continue
		}
		if data.attr("Recipient") != p.cfg.ACSURL {
			return SAMLSession{}, errors.New("saml: subject confirmation recipient mismatch")
		}
		if expectedRequestID != "" && data.attr("InResponseTo") != "" && data.attr("InResponseTo") != expectedRequestID {
			return SAMLSession{}, errors.New("saml: subject confirmation InResponseTo mismatch")
		}
		notOnOrAfter, err := parseSAMLTime(data.attr("NotOnOrAfter"))
		if err != nil || !now.Before(notOnOrAfter.Add(samlClockSkew)) {
			return SAMLSession{}, errors.New("saml: subject confirmation expired")
		}
		confirmed = true
		expires = notOnOrAfter
	}
	if !confirmed {
		return SAMLSession{}, errors.New("saml: no bearer subject confirmation")
	}
	conditions := a.child(samlAssertionNS, "Conditions")
	if conditions == nil {
		return SAMLSession{}, errors.New("saml: missing Conditions")
	}
	if v := conditions.attr("NotBefore"); v != "" {
		notBefore, err := parseSAMLTime(v)
		if err != nil || now.Add(samlClockSkew).Before(notBefore) {
			return SAMLSession{}, errors.New("saml: assertion not yet valid")
		}
	}
	notOnOrAfter, err := parseSAMLTime(conditions.attr("NotOnOrAfter"))
	if err != nil || !now.Before(notOnOrAfter.Add(samlClockSkew)) {
		return SAMLSession{}, errors.New("saml: assertion expired")
	}
	if notOnOrAfter.Before(expires) {
		expires = notOnOrAfter
	}
	audienceOK := false
	for _, restriction := range conditions.childrenMatching(samlAssertionNS, "AudienceRestriction") {
		for _, audience := range restriction.childrenMatching(samlAssertionNS, "Audience") {
			if strings.TrimSpace(audience.text()) == p.cfg.EntityID {
				audienceOK = true
			}
		}
	}
	if !audienceOK {
		return SAMLSession{}, errors.New("saml: audience mismatch")
	}
	// Replay: an assertion ID is single-use until it expires.
	assertionID := a.attr("ID") // non-empty: the verified Reference names it
	p.mu.Lock()
	for id, exp := range p.seen {
		if now.After(exp) {
			delete(p.seen, id)
		}
	}
	if _, replay := p.seen[assertionID]; replay {
		p.mu.Unlock()
		return SAMLSession{}, errors.New("saml: assertion replay rejected")
	}
	p.seen[assertionID] = expires.Add(samlClockSkew)
	p.mu.Unlock()

	groupAttr := p.cfg.GroupAttr
	if groupAttr == "" {
		groupAttr = "groups"
	}
	var groups []string
	if stmt := a.child(samlAssertionNS, "AttributeStatement"); stmt != nil {
		for _, attr := range stmt.childrenMatching(samlAssertionNS, "Attribute") {
			if attr.attr("Name") != groupAttr && attr.attr("FriendlyName") != groupAttr {
				continue
			}
			for _, value := range attr.childrenMatching(samlAssertionNS, "AttributeValue") {
				if v := strings.TrimSpace(value.text()); v != "" {
					groups = append(groups, v)
				}
			}
		}
	}
	id := Identity{Subject: strings.TrimSpace(nameID.text()), Groups: groups, Issuer: p.cfg.IdPEntityID}
	if !skipGroupCheck && !id.HasAnyGroup(p.cfg.Groups) {
		return SAMLSession{}, errors.New("saml: subject is not in a required group")
	}
	return SAMLSession{Identity: id, ExpiresAt: expires}, nil
}

func parseSAMLTime(v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, errors.New("empty time")
	}
	return time.Parse(time.RFC3339, v)
}

// --- XML Signature (enveloped, exclusive canonicalization) -----------------

func (p *SAMLProvider) verifySignature(root, assertion *xmlNode) error {
	var sigs []*xmlNode
	var walk func(n *xmlNode)
	walk = func(n *xmlNode) {
		if n.nsURI() == xmlDSigNS && n.local() == "Signature" {
			sigs = append(sigs, n)
		}
		for _, c := range n.elements() {
			walk(c)
		}
	}
	walk(root)
	if len(sigs) != 1 {
		return errors.New("saml: response must carry exactly one signature")
	}
	sig := sigs[0]
	if sig.parent != assertion && sig.parent != root {
		return errors.New("saml: signature is not on the assertion or response")
	}
	signedInfo := sig.child(xmlDSigNS, "SignedInfo")
	sigValue := sig.child(xmlDSigNS, "SignatureValue")
	if signedInfo == nil || sigValue == nil {
		return errors.New("saml: signature missing SignedInfo/SignatureValue")
	}
	canonMethod := signedInfo.child(xmlDSigNS, "CanonicalizationMethod")
	if canonMethod == nil || (canonMethod.attr("Algorithm") != excC14N && canonMethod.attr("Algorithm") != excC14NComments) {
		return errors.New("saml: unsupported canonicalization method")
	}
	sigMethod := signedInfo.child(xmlDSigNS, "SignatureMethod")
	if sigMethod == nil {
		return errors.New("saml: missing SignatureMethod")
	}
	refs := signedInfo.childrenMatching(xmlDSigNS, "Reference")
	if len(refs) != 1 {
		return errors.New("saml: signature must carry exactly one Reference")
	}
	ref := refs[0]
	uri := ref.attr("URI")
	if !strings.HasPrefix(uri, "#") || len(uri) < 2 {
		return errors.New("saml: unsupported Reference URI")
	}
	targetID := uri[1:]
	var target *xmlNode
	if assertion.attr("ID") == targetID {
		target = assertion
	} else if root.attr("ID") == targetID {
		target = root
	} else {
		return errors.New("saml: Reference does not name the assertion or response")
	}
	// The signature must sit inside (or on) what it signs, and the signed
	// node must cover the assertion we are about to trust.
	if sig.parent != target {
		return errors.New("saml: signature does not cover the assertion")
	}
	transforms := ref.child(xmlDSigNS, "Transforms")
	if transforms == nil {
		return errors.New("saml: missing Transforms")
	}
	inclusive := []string{}
	sawEnveloped, sawC14N := false, false
	for _, tr := range transforms.childrenMatching(xmlDSigNS, "Transform") {
		switch tr.attr("Algorithm") {
		case envelopedSig:
			sawEnveloped = true
		case excC14N, excC14NComments:
			sawC14N = true
			if inc := tr.child(excC14N, "InclusiveNamespaces"); inc != nil {
				inclusive = strings.Fields(inc.attr("PrefixList"))
			}
		default:
			return errors.New("saml: unsupported transform")
		}
	}
	if !sawEnveloped || !sawC14N {
		return errors.New("saml: transforms must include enveloped-signature and exclusive canonicalization")
	}
	digestMethod := ref.child(xmlDSigNS, "DigestMethod")
	digestValue := ref.child(xmlDSigNS, "DigestValue")
	if digestMethod == nil || digestValue == nil {
		return errors.New("saml: missing DigestMethod/DigestValue")
	}
	hashAlg, err := digestHash(digestMethod.attr("Algorithm"))
	if err != nil {
		return err
	}
	canon := canonicalize(target, sig, inclusive)
	h := hashAlg.New()
	h.Write(canon)
	wantDigest, err := base64.StdEncoding.DecodeString(strings.TrimSpace(digestValue.text()))
	if err != nil || !bytes.Equal(h.Sum(nil), wantDigest) {
		return errors.New("saml: assertion digest mismatch")
	}
	if keyInfo := sig.child(xmlDSigNS, "KeyInfo"); keyInfo != nil {
		if certEl := findDescendant(keyInfo, xmlDSigNS, "X509Certificate"); certEl != nil {
			der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(certEl.text()), ""))
			if err != nil || !bytes.Equal(der, p.idpCert.Raw) {
				return errors.New("saml: signing certificate does not match the pinned IdP certificate")
			}
		}
	}
	sigBytes, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(sigValue.text()), ""))
	if err != nil {
		return errors.New("saml: bad SignatureValue encoding")
	}
	signedInfoCanon := canonicalize(signedInfo, nil, inclusiveFor(signedInfo, canonMethod))
	return verifyXMLSignature(sigMethod.attr("Algorithm"), p.idpCert.PublicKey, signedInfoCanon, sigBytes)
}

func inclusiveFor(signedInfo, canonMethod *xmlNode) []string {
	if inc := canonMethod.child(excC14N, "InclusiveNamespaces"); inc != nil {
		return strings.Fields(inc.attr("PrefixList"))
	}
	return nil
}

func findDescendant(n *xmlNode, ns, local string) *xmlNode {
	for _, c := range n.elements() {
		if c.nsURI() == ns && c.local() == local {
			return c
		}
		if found := findDescendant(c, ns, local); found != nil {
			return found
		}
	}
	return nil
}

func digestHash(alg string) (crypto.Hash, error) {
	switch alg {
	case "http://www.w3.org/2001/04/xmlenc#sha256":
		return crypto.SHA256, nil
	case "http://www.w3.org/2001/04/xmldsig-more#sha384":
		return crypto.SHA384, nil
	case "http://www.w3.org/2001/04/xmlenc#sha512":
		return crypto.SHA512, nil
	default:
		return 0, errors.New("saml: unsupported digest method")
	}
}

func hashBytes(alg crypto.Hash, input []byte) []byte {
	var h hash.Hash
	switch alg {
	case crypto.SHA384:
		h = sha512.New384()
	case crypto.SHA512:
		h = sha512.New()
	default:
		h = sha256.New()
	}
	h.Write(input)
	return h.Sum(nil)
}

func verifyXMLSignature(alg string, key crypto.PublicKey, signedInfo, sig []byte) error {
	var hashAlg crypto.Hash
	rsaAlg, ecdsaAlg := false, false
	switch alg {
	case "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":
		hashAlg, rsaAlg = crypto.SHA256, true
	case "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384":
		hashAlg, rsaAlg = crypto.SHA384, true
	case "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512":
		hashAlg, rsaAlg = crypto.SHA512, true
	case "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256":
		hashAlg, ecdsaAlg = crypto.SHA256, true
	case "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384":
		hashAlg, ecdsaAlg = crypto.SHA384, true
	case "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512":
		hashAlg, ecdsaAlg = crypto.SHA512, true
	default:
		return errors.New("saml: unsupported signature method")
	}
	sum := hashBytes(hashAlg, signedInfo)
	if rsaAlg {
		pub, ok := key.(*rsa.PublicKey)
		if !ok || rsa.VerifyPKCS1v15(pub, hashAlg, sum, sig) != nil {
			return errors.New("saml: signature verification failed")
		}
		return nil
	}
	_ = ecdsaAlg
	pub, ok := key.(*ecdsa.PublicKey)
	if !ok || len(sig)%2 != 0 {
		return errors.New("saml: signature verification failed")
	}
	r := new(big.Int).SetBytes(sig[:len(sig)/2])
	s := new(big.Int).SetBytes(sig[len(sig)/2:])
	if !ecdsa.Verify(pub, sum, r, s) {
		return errors.New("saml: signature verification failed")
	}
	return nil
}

// --- minimal XML tree -------------------------------------------------------

type xmlAttr struct{ name, value string }

type xmlNode struct {
	name     string // qualified name as written
	attrs    []xmlAttr
	children []any // *xmlNode or string (character data)
	parent   *xmlNode
}

func (n *xmlNode) local() string {
	if i := strings.IndexByte(n.name, ':'); i >= 0 {
		return n.name[i+1:]
	}
	return n.name
}

func (n *xmlNode) prefix() string {
	if i := strings.IndexByte(n.name, ':'); i >= 0 {
		return n.name[:i]
	}
	return ""
}

// namespaces returns in-scope prefix -> URI ("" key is the default ns).
func (n *xmlNode) namespaces() map[string]string {
	var chain []*xmlNode
	for cur := n; cur != nil; cur = cur.parent {
		chain = append(chain, cur)
	}
	out := map[string]string{}
	for i := len(chain) - 1; i >= 0; i-- {
		for _, a := range chain[i].attrs {
			if a.name == "xmlns" {
				out[""] = a.value
			} else if strings.HasPrefix(a.name, "xmlns:") {
				out[a.name[len("xmlns:"):]] = a.value
			}
		}
	}
	return out
}

func (n *xmlNode) nsURI() string {
	return n.namespaces()[n.prefix()]
}

func (n *xmlNode) attr(name string) string {
	for _, a := range n.attrs {
		if a.name == name {
			return a.value
		}
	}
	return ""
}

func (n *xmlNode) elements() []*xmlNode {
	var out []*xmlNode
	for _, c := range n.children {
		if el, ok := c.(*xmlNode); ok {
			out = append(out, el)
		}
	}
	return out
}

func (n *xmlNode) childrenMatching(ns, local string) []*xmlNode {
	var out []*xmlNode
	for _, el := range n.elements() {
		if el.local() == local && el.nsURI() == ns {
			out = append(out, el)
		}
	}
	return out
}

func (n *xmlNode) child(ns, local string) *xmlNode {
	matches := n.childrenMatching(ns, local)
	if len(matches) == 0 {
		return nil
	}
	return matches[0]
}

func (n *xmlNode) text() string {
	var b strings.Builder
	for _, c := range n.children {
		switch t := c.(type) {
		case string:
			b.WriteString(t)
		case *xmlNode:
			b.WriteString(t.text())
		}
	}
	return b.String()
}

// parseXML parses one XML document into a tree, preserving qualified
// names, attribute order, and character data for canonicalization.
// DOCTYPE is rejected outright (no entity expansion surface).
func parseXML(raw []byte) (*xmlNode, error) {
	s := string(raw)
	if strings.Contains(s, "<!DOCTYPE") {
		return nil, errors.New("DOCTYPE is not allowed")
	}
	pos := 0
	var root *xmlNode
	var stack []*xmlNode
	appendText := func(text string) error {
		if len(stack) == 0 {
			if strings.TrimSpace(text) != "" {
				return errors.New("character data outside root element")
			}
			return nil
		}
		decoded, err := decodeEntities(text)
		if err != nil {
			return err
		}
		if decoded != "" {
			top := stack[len(stack)-1]
			top.children = append(top.children, decoded)
		}
		return nil
	}
	for pos < len(s) {
		lt := strings.IndexByte(s[pos:], '<')
		if lt < 0 {
			if err := appendText(s[pos:]); err != nil {
				return nil, err
			}
			pos = len(s)
			break
		}
		if lt > 0 {
			if err := appendText(s[pos : pos+lt]); err != nil {
				return nil, err
			}
			pos += lt
		}
		switch {
		case strings.HasPrefix(s[pos:], "<?"):
			end := strings.Index(s[pos:], "?>")
			if end < 0 {
				return nil, errors.New("unterminated processing instruction")
			}
			pos += end + 2
		case strings.HasPrefix(s[pos:], "<!--"):
			end := strings.Index(s[pos:], "-->")
			if end < 0 {
				return nil, errors.New("unterminated comment")
			}
			pos += end + 3
		case strings.HasPrefix(s[pos:], "<![CDATA["):
			end := strings.Index(s[pos:], "]]>")
			if end < 0 {
				return nil, errors.New("unterminated CDATA")
			}
			if len(stack) == 0 {
				return nil, errors.New("CDATA outside root element")
			}
			top := stack[len(stack)-1]
			top.children = append(top.children, s[pos+9:pos+end])
			pos += end + 3
		case strings.HasPrefix(s[pos:], "</"):
			end := strings.IndexByte(s[pos:], '>')
			if end < 0 {
				return nil, errors.New("unterminated end tag")
			}
			name := strings.TrimSpace(s[pos+2 : pos+end])
			if len(stack) == 0 || stack[len(stack)-1].name != name {
				return nil, fmt.Errorf("mismatched end tag %q", name)
			}
			stack = stack[:len(stack)-1]
			pos += end + 1
		case strings.HasPrefix(s[pos:], "<!"):
			return nil, errors.New("unsupported markup declaration")
		default:
			node, selfClosing, next, err := parseStartTag(s, pos)
			if err != nil {
				return nil, err
			}
			pos = next
			if len(stack) == 0 {
				if root != nil {
					return nil, errors.New("multiple root elements")
				}
				root = node
			} else {
				parent := stack[len(stack)-1]
				node.parent = parent
				parent.children = append(parent.children, node)
			}
			if !selfClosing {
				stack = append(stack, node)
			}
		}
	}
	if len(stack) != 0 {
		return nil, errors.New("unterminated element")
	}
	if root == nil {
		return nil, errors.New("empty document")
	}
	return root, nil
}

func parseStartTag(s string, pos int) (*xmlNode, bool, int, error) {
	i := pos + 1
	start := i
	for i < len(s) && !strings.ContainsRune(" \t\r\n/>", rune(s[i])) {
		i++
	}
	if i == start {
		return nil, false, 0, errors.New("empty tag name")
	}
	node := &xmlNode{name: s[start:i]}
	for {
		for i < len(s) && strings.ContainsRune(" \t\r\n", rune(s[i])) {
			i++
		}
		if i >= len(s) {
			return nil, false, 0, errors.New("unterminated start tag")
		}
		if s[i] == '>' {
			return node, false, i + 1, nil
		}
		if s[i] == '/' {
			if i+1 < len(s) && s[i+1] == '>' {
				return node, true, i + 2, nil
			}
			return nil, false, 0, errors.New("bad start tag")
		}
		attrStart := i
		for i < len(s) && !strings.ContainsRune(" \t\r\n=/>", rune(s[i])) {
			i++
		}
		if i == attrStart {
			return nil, false, 0, errors.New("bad attribute")
		}
		attrName := s[attrStart:i]
		for i < len(s) && strings.ContainsRune(" \t\r\n", rune(s[i])) {
			i++
		}
		if i >= len(s) || s[i] != '=' {
			return nil, false, 0, errors.New("attribute without value")
		}
		i++
		for i < len(s) && strings.ContainsRune(" \t\r\n", rune(s[i])) {
			i++
		}
		if i >= len(s) || (s[i] != '"' && s[i] != '\'') {
			return nil, false, 0, errors.New("attribute value must be quoted")
		}
		quote := s[i]
		i++
		end := strings.IndexByte(s[i:], quote)
		if end < 0 {
			return nil, false, 0, errors.New("unterminated attribute value")
		}
		value, err := decodeEntities(normalizeAttrValue(s[i : i+end]))
		if err != nil {
			return nil, false, 0, err
		}
		i += end + 1
		for _, a := range node.attrs {
			if a.name == attrName {
				return nil, false, 0, fmt.Errorf("duplicate attribute %q", attrName)
			}
		}
		node.attrs = append(node.attrs, xmlAttr{attrName, value})
	}
}

// normalizeAttrValue applies XML attribute-value normalization for
// literal whitespace (character references survive via decodeEntities
// running afterwards on the still-encoded text).
func normalizeAttrValue(v string) string {
	return strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace(v)
}

func decodeEntities(s string) (string, error) {
	if !strings.Contains(s, "&") {
		return s, nil
	}
	var b strings.Builder
	for {
		amp := strings.IndexByte(s, '&')
		if amp < 0 {
			b.WriteString(s)
			return b.String(), nil
		}
		b.WriteString(s[:amp])
		semi := strings.IndexByte(s[amp:], ';')
		if semi < 0 {
			return "", errors.New("unterminated entity reference")
		}
		entity := s[amp+1 : amp+semi]
		switch entity {
		case "amp":
			b.WriteByte('&')
		case "lt":
			b.WriteByte('<')
		case "gt":
			b.WriteByte('>')
		case "quot":
			b.WriteByte('"')
		case "apos":
			b.WriteByte('\'')
		default:
			if strings.HasPrefix(entity, "#x") || strings.HasPrefix(entity, "#X") {
				n, err := strconv.ParseInt(entity[2:], 16, 32)
				if err != nil {
					return "", errors.New("bad character reference")
				}
				b.WriteRune(rune(n))
			} else if strings.HasPrefix(entity, "#") {
				n, err := strconv.ParseInt(entity[1:], 10, 32)
				if err != nil {
					return "", errors.New("bad character reference")
				}
				b.WriteRune(rune(n))
			} else {
				return "", fmt.Errorf("unknown entity %q", entity)
			}
		}
		s = s[amp+semi+1:]
	}
}

// canonicalize renders node in exclusive canonical XML form. exclude (the
// enveloped Signature) is omitted. inclusive lists extra namespace
// prefixes from InclusiveNamespaces.
func canonicalize(node, exclude *xmlNode, inclusive []string) []byte {
	var b strings.Builder
	renderCanonical(&b, node, exclude, inclusive, map[string]string{})
	return []byte(b.String())
}

func renderCanonical(b *strings.Builder, n, exclude *xmlNode, inclusive []string, rendered map[string]string) {
	if n == exclude {
		return
	}
	inScope := n.namespaces()
	utilized := map[string]string{}
	if p := n.prefix(); p != "" {
		if uri, ok := inScope[p]; ok {
			utilized[p] = uri
		}
	} else if uri, ok := inScope[""]; ok {
		utilized[""] = uri
	}
	type attr struct{ name, value, nsURI, local string }
	var attrs []attr
	for _, a := range n.attrs {
		if a.name == "xmlns" || strings.HasPrefix(a.name, "xmlns:") {
			continue
		}
		nsURI, local := "", a.name
		if i := strings.IndexByte(a.name, ':'); i >= 0 {
			prefix := a.name[:i]
			local = a.name[i+1:]
			if prefix != "xml" {
				nsURI = inScope[prefix]
				if uri, ok := inScope[prefix]; ok {
					utilized[prefix] = uri
				}
			} else {
				nsURI = "http://www.w3.org/XML/1998/namespace"
			}
		}
		attrs = append(attrs, attr{a.name, a.value, nsURI, local})
	}
	for _, prefix := range inclusive {
		key := prefix
		if prefix == "#default" {
			key = ""
		}
		if uri, ok := inScope[key]; ok {
			utilized[key] = uri
		}
	}
	// Emit namespace declarations not already rendered identically by an
	// ancestor in the canonical output.
	var declPrefixes []string
	for prefix, uri := range utilized {
		if prev, ok := rendered[prefix]; !ok || prev != uri {
			declPrefixes = append(declPrefixes, prefix)
		}
	}
	sort.Strings(declPrefixes) // "" (default) sorts first
	childRendered := map[string]string{}
	for k, v := range rendered {
		childRendered[k] = v
	}
	b.WriteByte('<')
	b.WriteString(n.name)
	for _, prefix := range declPrefixes {
		if prefix == "" {
			fmt.Fprintf(b, ` xmlns=%q`, escapeAttr(utilized[prefix]))
		} else {
			fmt.Fprintf(b, ` xmlns:%s=%q`, prefix, escapeAttr(utilized[prefix]))
		}
		childRendered[prefix] = utilized[prefix]
	}
	sort.Slice(attrs, func(i, j int) bool {
		if attrs[i].nsURI != attrs[j].nsURI {
			return attrs[i].nsURI < attrs[j].nsURI
		}
		return attrs[i].local < attrs[j].local
	})
	for _, a := range attrs {
		fmt.Fprintf(b, ` %s=%q`, a.name, escapeAttr(a.value))
	}
	b.WriteByte('>')
	for _, c := range n.children {
		switch t := c.(type) {
		case string:
			b.WriteString(escapeText(t))
		case *xmlNode:
			renderCanonical(b, t, exclude, inclusive, childRendered)
		}
	}
	b.WriteString("</")
	b.WriteString(n.name)
	b.WriteByte('>')
}

func escapeAttr(v string) string {
	var b strings.Builder
	for _, r := range v {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '"':
			b.WriteString("&quot;")
		case '\t':
			b.WriteString("&#x9;")
		case '\n':
			b.WriteString("&#xA;")
		case '\r':
			b.WriteString("&#xD;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func escapeText(v string) string {
	var b strings.Builder
	for _, r := range v {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '\r':
			b.WriteString("&#xD;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// httpStatusForSAML keeps handler code in authserver.go small.
func samlHTTPError(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"saml validation failed"}` + "\n"))
}
