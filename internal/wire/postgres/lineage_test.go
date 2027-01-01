package postgres

import (
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
)

// The 21 OSS Podman proof queries: derived/tainted ones must be
// rejected in strict mode; direct/pattern-maskable ones must flow.
func TestDerivedSensitiveStatement(t *testing.T) {
	blocked := []string{
		"SELECT substr(email,1,4) FROM customers ORDER BY id;",
		"SELECT substr(ssn,8,4) FROM customers ORDER BY id;",
		"SELECT left(email,4) FROM customers ORDER BY id;",
		"SELECT split_part(email,'@',1) FROM customers ORDER BY id;",
		"SELECT reverse(email) FROM customers ORDER BY id;",
		"SELECT CASE WHEN email LIKE 'm%' THEN 'starts-m' ELSE 'other' END FROM customers ORDER BY id;",
		"SELECT length(email) FROM customers ORDER BY id;",
		"SELECT md5(email) FROM customers ORDER BY id;",
		"SELECT COUNT(*) FROM customers WHERE email LIKE '%@x.com';",
		"SELECT COUNT(*) FROM customers WHERE ssn LIKE '123%';",
		"SELECT split_part(email,'@',2), COUNT(*) FROM customers GROUP BY 1 ORDER BY 1;",
		"SELECT * FROM (SELECT substr(email,1,4) FROM customers) t;",
	}
	for _, q := range blocked {
		if !mask.DerivedSensitive(q, nil) {
			t.Errorf("want blocked: %s", q)
		}
	}
	allowed := []string{
		"SELECT * FROM customers ORDER BY id;",
		"SELECT email AS x FROM customers ORDER BY id;",
		"SELECT upper(email) FROM customers ORDER BY id;",
		"SELECT lower(email) FROM customers;",
		"SELECT * FROM (SELECT email FROM customers) t;",
		"SELECT name || ' <' || email || '>' FROM customers ORDER BY id;",
		"SELECT COUNT(*) FROM customers;",
		"SELECT ssn FROM customers WHERE id=3;",
		"SELECT ssn_alt FROM customers ORDER BY id;",
		"SELECT card FROM customers ORDER BY id;",
		"SELECT name FROM customers WHERE email='maya@example.com';",
		"SELECT count(*) FROM customers WHERE id > 1;",
		"SELECT substr(name,1,4) FROM customers;",
	}
	for _, q := range allowed {
		if mask.DerivedSensitive(q, nil) {
			t.Errorf("want allowed: %s", q)
		}
	}
}
