package mask

import (
	"strings"
	"testing"
)

func TestLabelCanonicalMapping(t *testing.T) {
	want := map[string]string{
		"EMAIL_ADDRESS": "[EMAIL]", "US_SSN": "[SSN]", "US_ITIN": "[ITIN]",
		"PHONE_NUMBER": "[PHONE]", "CREDIT_CARD": "[CREDIT_CARD]",
		"PERSON": "[NAME]", "LOCATION": "[LOCATION]", "DATE_TIME": "[DATE]",
		"DOB": "[DOB]", "DATE_OF_BIRTH": "[DOB]", "URL": "[URL]",
		"IP_ADDRESS": "[IP]", "MAC_ADDRESS": "[MAC]", "IBAN_CODE": "[IBAN]",
		"ORGANIZATION": "[ORG]", "SALARY": "[SALARY]",
		// Case/space-insensitive entity names.
		" email_address ": "[EMAIL]",
	}
	for entity, label := range want {
		if got := Label(entity); got != label {
			t.Errorf("Label(%q) = %q, want %q", entity, got, label)
		}
	}
	t.Log("REDACTED label-canonical email=[EMAIL] ssn=[SSN]")
}

func TestLabelUndecidedAndCustom(t *testing.T) {
	// Known-but-undecided entities and internals render [MASKED],
	// never an invented abbreviation.
	for _, e := range []string{"", "DEFAULT", "SECRET", "CUSTOM", "CRYPTO",
		"US_PASSPORT", "VIN", "API_KEY", "JWT_TOKEN", "PRIVATE_KEY",
		"US_BANK_NUMBER", "MEDICAL_LICENSE", "NRP", "BITCOIN_ADDRESS"} {
		if got := Label(e); got != "[MASKED]" {
			t.Errorf("Label(%q) = %q, want [MASKED]", e, got)
		}
	}
	// Every known entity renders either its decided label or [MASKED].
	for _, e := range KnownEntities() {
		if got := Label(e); got != "[MASKED]" && entityLabels[e] != got {
			t.Errorf("Label(%q) = %q, want decided label or [MASKED]", e, got)
		}
	}
	// Customer-defined entities render their sanitized name.
	if got := Label("ACME_ACCOUNT_NUMBER"); got != "[ACME_ACCOUNT_NUMBER]" {
		t.Errorf("custom entity = %q", got)
	}
	if got := Label("OBJECT_ID"); got != "[OBJECT_ID]" {
		t.Errorf("OBJECT_ID = %q", got)
	}
	// A custom label colliding with a builtin is allowed but cannot
	// escape the brackets.
	if got := Label("EMAIL] [SSN"); got != "[EMAIL_SSN]" {
		t.Errorf("bracket escape = %q", got)
	}
	if got := Label("!!!"); got != "[MASKED]" {
		t.Errorf("unsanitizable entity = %q", got)
	}
}

func TestSanitizeAndCustomLabel(t *testing.T) {
	cases := map[string]string{
		"acme account":                 "ACME_ACCOUNT",
		"--a--b__c--":                  "A_B_C",
		"[EMAIL]":                      "EMAIL",
		"a/b.c:d":                      "A_B_C_D",
		"!!!":                          "",
		strings.Repeat("x", 40):        strings.Repeat("X", maxLabelLen),
		strings.Repeat("x", 31) + "-y": strings.Repeat("X", 31),
	}
	for in, want := range cases {
		if got := SanitizeLabel(in); got != want {
			t.Errorf("SanitizeLabel(%q) = %q, want %q", in, got, want)
		}
	}
	if got := CustomLabel("member id", "acct_no"); got != "[MEMBER_ID]" {
		t.Errorf("CustomLabel label = %q", got)
	}
	if got := CustomLabel("", "acct_no"); got != "[ACCT_NO]" {
		t.Errorf("CustomLabel column fallback = %q", got)
	}
	if got := CustomLabel("!!!", "acct_no"); got != "[MASKED]" {
		t.Errorf("CustomLabel unusable label = %q", got)
	}
	if got := CustomLabel("", ""); got != "[MASKED]" {
		t.Errorf("CustomLabel neither = %q", got)
	}
}

func TestColumnLabel(t *testing.T) {
	cases := map[string]string{
		"email": "[EMAIL]", "email_address": "[EMAIL]", "customer_email": "[EMAIL]",
		"ssn": "[SSN]", "phone_number": "[PHONE]", "full_name": "[NAME]",
		"dob": "[DOB]", "salary": "[SALARY]", "tax_id": "[TAX_ID]",
		"member-id": "[MEMBER_ID]", "passport": "[PASSPORT]",
		"password": "[PASSWORD]", "$oid": "[OID]", "!!!": "[MASKED]", "": "[MASKED]",
	}
	for col, want := range cases {
		if got := ColumnLabel(col); got != want {
			t.Errorf("ColumnLabel(%q) = %q, want %q", col, got, want)
		}
	}
}

func TestNormalizeAndIsMaskedToken(t *testing.T) {
	normalize := map[string]string{
		"[REDACTED]": "[MASKED]", "[redacted]": "[MASKED]",
		"***redacted***": "[MASKED]", "<redacted>": "[MASKED]",
		"[REDACTED:EMAIL_ADDRESS]": "[EMAIL]", "[REDACTED:US_SSN]": "[SSN]",
		"[REDACTED:ssn]": "[SSN]", "[REDACTED:VIN]": "[MASKED]",
		"[REDACTED:ACME_ACCOUNT_NUMBER]": "[ACME_ACCOUNT_NUMBER]",
		"[email]":                        "[EMAIL]", "[salary]": "[SALARY]",
	}
	for in, want := range normalize {
		got, ok := NormalizeToken(in)
		if !ok || got != want {
			t.Errorf("NormalizeToken(%q) = %q,%v want %q,true", in, got, ok, want)
		}
		if !IsMaskedToken(in) {
			t.Errorf("IsMaskedToken(%q) = false, want true (old format)", in)
		}
	}
	for _, s := range []string{"[EMAIL]", "[SSN]", "[MASKED]", "[ACME_ACCOUNT_NUMBER]"} {
		if !IsMaskedToken(s) {
			t.Errorf("IsMaskedToken(%q) = false, want true (new format)", s)
		}
		if got, ok := NormalizeToken(s); ok || got != s {
			t.Errorf("NormalizeToken(%q) = %q,%v, want unchanged,false", s, got, ok)
		}
	}
	for _, s := range []string{"", "hello", "[hello world]", "[]", "[123]",
		"[" + strings.Repeat("A", maxLabelLen+1) + "]", "EMAIL", "[EMAIL"} {
		if IsMaskedToken(s) {
			t.Errorf("IsMaskedToken(%q) = true, want false", s)
		}
	}
}
