package mask

import (
	"context"
	"testing"
)

// Customer-declared columns: any name, any entity, glob/regex,
// path-scoped — not a hardcoded few.
func TestClassifierCustomerRules(t *testing.T) {
	clf, err := NewClassifier([]ColumnRule{
		{Match: "customers.acct_no", Entity: "ACME_ACCOUNT_NUMBER"},
		{Match: "*.member_id", Entity: "MEMBER_ID"},
		{Match: "regex:col_[0-9]+", Entity: "CUSTOM"},
		{Match: "notes", Entity: "CUSTOM", Derived: "allow"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, name, entity, derived string }{
		{"customers.acct_no", "acct_no", "ACME_ACCOUNT_NUMBER", "block"},
		{"orders.acct_no", "acct_no", "", ""}, // path-scoped: other table not classified
		{"public.members.member_id", "member_id", "MEMBER_ID", "block"},
		{"", "col_7", "CUSTOM", "block"},
		{"", "notes", "CUSTOM", "allow"},
		{"", "email", "EMAIL_ADDRESS", "block"},     // default floor still applies
		{"", "passport_no", "US_PASSPORT", "block"}, // beyond the old four names
		{"", "api_key", "SECRET", "block"},          // secret-like default
		{"", "mailing_list_id", "", ""},             // no email token, not classified
	} {
		cl, ok := clf.Classify(tc.path, tc.name)
		if tc.entity == "" {
			if ok {
				t.Errorf("%s/%s: classified %s, want none", tc.path, tc.name, cl.Entity)
			}
			continue
		}
		if !ok || cl.Entity != tc.entity || cl.Derived != tc.derived {
			t.Errorf("%s/%s: got %+v ok=%v want %s/%s", tc.path, tc.name, cl, ok, tc.entity, tc.derived)
		}
	}
	for _, bad := range []ColumnRule{
		{Match: "", Entity: "X"},
		{Match: "x", Entity: "bad-entity"},
		{Match: "x", Entity: "X", Derived: "maybe"},
		{Match: "regex:[", Entity: "X"},
		{Match: "[bad", Entity: "X"},
	} {
		if _, err := NewClassifier([]ColumnRule{bad}); err == nil {
			t.Errorf("rule %+v: want error", bad)
		}
	}
}

// Whole-cell: customer column redacts in any format with its own
// entity label; secret-like defaults redact even when no entity
// list enables them.
func TestLocalCustomerColumn(t *testing.T) {
	l := NewLocal(LocalConfig{
		Entities: []string{"EMAIL_ADDRESS"},
		Columns:  []ColumnRule{{Match: "*.acct_no", Entity: "ACME_ACCOUNT_NUMBER"}},
	})
	for _, tc := range []struct{ col, val, want string }{
		{"acct_no", "ACME-123", "[REDACTED:ACME_ACCOUNT_NUMBER]"},
		{"api_key", "sk-live-123", "[REDACTED:SECRET]"},
		{"name", "Maya Patel", "Maya Patel"},
	} {
		row, err := l.MaskRow(context.Background(),
			[]Column{{Name: tc.col, Path: "customers." + tc.col, Text: true, FreeText: true}},
			[][]byte{[]byte(tc.val)})
		if err != nil {
			t.Fatal(err)
		}
		if string(row[0]) != tc.want {
			t.Errorf("%s: got %q want %q", tc.col, row[0], tc.want)
		}
	}
}

// Generalized derived guard: expression shapes and customer
// columns, not enumerated cases.
func TestDerivedSensitiveGeneralized(t *testing.T) {
	clf, err := NewClassifier([]ColumnRule{
		{Match: "acct_no", Entity: "ACME_ACCOUNT_NUMBER"},
		{Match: "notes", Entity: "CUSTOM", Derived: "allow"},
	})
	if err != nil {
		t.Fatal(err)
	}
	blocked := []string{
		"SELECT substr(acct_no,1,4) FROM customers",            // customer column, innocuous name
		"SELECT upper(substr(email,1,4)) FROM customers",       // nested inside allowed fn
		"SELECT 'x' || substr(email,1,4) FROM customers",       // nested inside concat
		"SELECT email::text FROM customers",                    // cast (PG)
		"SELECT CAST(email AS varchar) FROM customers",         // cast (standard)
		"SELECT email ->> 'x' FROM customers",                  // JSON extraction
		"SELECT email LIKE 'm%' FROM customers",                // select-list probe
		"SELECT length(password) FROM users",                   // secret-like default
		"SELECT substr(passport_no,1,2) FROM customers",        // default beyond old four
		"SELECT row_number() OVER (PARTITION BY email) FROM t", // window partition
		"SELECT name FROM t WHERE EXISTS (SELECT 1 FROM u WHERE u.email = t.email)",
		"SELECT count(*) FROM t JOIN u ON u.email = t.email",  // tainted join aggregate
		"SELECT substring(email FROM 1 FOR 4) FROM customers", // substring syntax
		"SELECT email + 1 FROM customers",                     // arithmetic
	}
	for _, q := range blocked {
		if !DerivedSensitive(q, clf) {
			t.Errorf("want blocked: %s", q)
		}
	}
	allowed := []string{
		"SELECT acct_no FROM customers", // direct customer column (masked whole-cell)
		"SELECT upper(email) FROM customers",
		"SELECT name || ' <' || email || '>' FROM customers",
		"SELECT name FROM customers WHERE email = 'maya@example.com'",
		"SELECT count(*) FROM customers",
		"SELECT substr(notes,1,4) FROM customers", // derived: allow override
		"SELECT substr(name,1,4) FROM customers",
	}
	for _, q := range allowed {
		if DerivedSensitive(q, clf) {
			t.Errorf("want allowed: %s", q)
		}
	}
}
