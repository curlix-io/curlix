package mongo

import (
	"bytes"
	"context"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
)

// _id ObjectId / dob datetime on the wire: shown by default
// (identifier / ordinary date), zeroed when declared or
// name-classified as DOB. A mask.columns declaration used to be
// inert here because scalars are FreeText=false.
func TestMaskScalarOIDAndDOB(t *testing.T) {
	oid := []byte{0x50, 0x7f, 0x1f, 0x77, 0xbc, 0xf8, 0x6c, 0xd7, 0x99, 0x43, 0x90, 0x11}
	dt := []byte{0x00, 0x40, 0x8f, 0x2a, 0x00, 0x00, 0x00, 0x00}
	declared := &bsonMasker{ctx: context.Background(), masker: mask.NewLocal(mask.LocalConfig{
		Columns: []mask.ColumnRule{{Match: "_id", Entity: "OBJECT_ID"}},
	})}
	plain := &bsonMasker{ctx: context.Background(), masker: mask.NewLocal(mask.LocalConfig{})}

	if out, err := plain.maskScalar("_id", "_id", bsonObjectID, oid); err != nil || !bytes.Equal(out, oid) {
		t.Errorf("undeclared _id: out=% x err=%v, want unchanged", out, err)
	}
	if out, err := declared.maskScalar("_id", "_id", bsonObjectID, oid); err != nil || !bytes.Equal(out, make([]byte, 12)) {
		t.Errorf("declared _id: out=% x err=%v, want 12 zero bytes", out, err)
	}
	if out, err := plain.maskScalar("dob", "dob", bsonDatetime, dt); err != nil || !bytes.Equal(out, make([]byte, 8)) {
		t.Errorf("dob datetime: out=% x err=%v, want 8 zero bytes", out, err)
	}
	if out, err := plain.maskScalar("created_at", "created_at", bsonDatetime, dt); err != nil || !bytes.Equal(out, dt) {
		t.Errorf("created_at datetime: out=% x err=%v, want unchanged", out, err)
	}
}
