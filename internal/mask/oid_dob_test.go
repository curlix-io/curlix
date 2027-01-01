package mask

import (
	"context"
	"testing"
)

// OID / DOB-lookalikes (Varun, PR #39 review): _id/oid are
// identifiers, shown by default but declarable — including the
// typed ObjectId scalar, where a declaration used to be inert.
// DOB masks by name+shape (dob column, or cue in free text);
// an ordinary date (created_at) is not a birthdate.
func TestOIDAndDOBLookalikes(t *testing.T) {
	oid := "507f1f77bcf86cd799439011" // ObjectId hex; prefix = creation second
	for _, tc := range []struct {
		name string
		col  Column
		val  string
		cfg  LocalConfig
		want string
	}{
		// Shown by default: identifier, not secret.
		{"_id string default", Column{Name: "_id", Path: "_id", Text: true, FreeText: true}, oid, LocalConfig{}, oid},
		{"oid string default", Column{Name: "oid", Path: "oid", Text: true, FreeText: true}, oid, LocalConfig{}, oid},
		{"$oid extjson default", Column{Name: "$oid", Path: "_id.$oid", Text: true, FreeText: true}, oid, LocalConfig{}, oid},
		{"_id ObjectId scalar default", Column{Name: "_id", Path: "_id", Text: true, TypeKind: TypeKindObjectID}, oid, LocalConfig{}, oid},
		// Declarable, every shape.
		{"_id string declared", Column{Name: "_id", Path: "_id", Text: true, FreeText: true}, oid,
			LocalConfig{Columns: []ColumnRule{{Match: "_id", Entity: "OBJECT_ID"}}}, "[REDACTED:OBJECT_ID]"},
		{"_id ObjectId scalar declared", Column{Name: "_id", Path: "_id", Text: true, TypeKind: TypeKindObjectID}, oid,
			LocalConfig{Columns: []ColumnRule{{Match: "_id", Entity: "OBJECT_ID"}}}, "000000000000000000000000"},
		{"$oid declared", Column{Name: "$oid", Path: "_id.$oid", Text: true, FreeText: true}, oid,
			LocalConfig{Columns: []ColumnRule{{Match: "$oid", Entity: "OBJECT_ID"}}}, "[REDACTED:OBJECT_ID]"},
		// DOB by name, any format, default-on.
		{"dob string", Column{Name: "dob", Path: "dob", Text: true, FreeText: true}, "1990-05-17", LocalConfig{}, "[REDACTED:DATE_OF_BIRTH]"},
		{"date_of_birth invalid string", Column{Name: "date_of_birth", Path: "date_of_birth", Text: true, FreeText: true}, "not-a-date", LocalConfig{}, "[REDACTED:DATE_OF_BIRTH]"},
		{"dob BSON datetime scalar", Column{Name: "dob", Path: "dob", Text: true, TypeKind: TypeKindDate}, "1990-05-17", LocalConfig{}, "0001-01-01"},
		{"birthdate SQL date", Column{Name: "birthdate", Path: "birthdate", Text: true, TypeKind: TypeKindSQLDate}, "1990-05-17", LocalConfig{}, "2000-01-01"},
		// Lookalikes stay visible: date shape alone is not DOB.
		{"created_at string", Column{Name: "created_at", Path: "created_at", Text: true, FreeText: true}, "1990-05-17", LocalConfig{}, "1990-05-17"},
		{"order_date datetime scalar", Column{Name: "order_date", Path: "order_date", Text: true, TypeKind: TypeKindDate}, "1990-05-17", LocalConfig{}, "1990-05-17"},
		{"undeclared custom date", Column{Name: "x7", Path: "x7", Text: true, FreeText: true}, "1990-05-17", LocalConfig{}, "1990-05-17"},
		// Cue in free text masks; bare date in notes does not.
		{"notes with dob cue", Column{Name: "notes", Path: "notes", Text: true, FreeText: true}, "dob: 1990-05-17 ok", LocalConfig{}, "dob: [REDACTED:DATE_OF_BIRTH] ok"},
		{"notes bare date", Column{Name: "notes", Path: "notes", Text: true, FreeText: true}, "on 1990-05-17 ok", LocalConfig{}, "on 1990-05-17 ok"},
		// Opting into DATE_TIME is the customer's call: then any
		// date masks, created_at included.
		{"created_at DATE_TIME opt-in", Column{Name: "created_at", Path: "created_at", Text: true, FreeText: true}, "1990-05-17",
			LocalConfig{Entities: []string{"DATE_TIME"}}, "[REDACTED:DATE_TIME]"},
	} {
		l := NewLocal(tc.cfg)
		out, err := l.MaskRow(context.Background(), []Column{tc.col}, [][]byte{[]byte(tc.val)})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := string(out[0]); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}
