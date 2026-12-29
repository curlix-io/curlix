package postgres

import (
	"bytes"
	"context"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/pathlabel/label"
)

// TestRedactionBehaviorReport_PostgresBinaryTypedColumns prints a deterministic before/after
// report for every supported PostgreSQL binary date/time type. Values are synthetic byte fixtures;
// no production data is logged. The test covers both a confirmed label (must redact) and no label
// (must preserve the original bytes), making the effect visible in CI's verbose test output.
func TestRedactionBehaviorReport_PostgresBinaryTypedColumns(t *testing.T) {
	tests := []struct {
		name     string
		oid      uint32
		original []byte
	}{
		{name: "date", oid: 1082, original: []byte{0, 0, 0, 42}},
		{name: "time", oid: 1083, original: []byte{0, 0, 0, 0, 0, 0, 0, 42}},
		{name: "timestamp", oid: 1114, original: []byte{0, 0, 0, 0, 0, 0, 0, 42}},
		{name: "timestamptz", oid: 1184, original: []byte{0, 0, 0, 0, 0, 0, 0, 42}},
		{name: "interval", oid: 1186, original: append([]byte{0, 0, 0, 0, 0, 0, 0, 42}, make([]byte, 8)...)},
		{name: "timetz", oid: 1266, original: append([]byte{0, 0, 0, 0, 0, 0, 0, 42}, []byte{0, 0, 0, 1}...)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			description := rowDescriptionPayloadFull(
				[]string{"sensitive_value"}, []uint32{123}, []int16{1}, []uint32{tc.oid},
			)
			description[len(description)-1] = 1 // PostgreSQL binary format.
			resolver := objectIDResolver(func(context.Context, uint32, int16) (string, string) {
				return "report:postgres:public:records", "sensitive_value"
			})
			cols := parseRowDescription(context.Background(), description, resolver)
			if len(cols) != 1 || !cols[0].BinaryFormat {
				t.Fatalf("expected one binary column, got %+v", cols)
			}

			before := append([]byte(nil), tc.original...)
			store := label.NewMemStore()
			if err := store.Put(context.Background(), label.Label{
				ObjectID:  "report:postgres:public:records",
				FieldPath: "sensitive_value",
				Source:    label.SourceManual,
				Profile:   "full_redact",
			}); err != nil {
				t.Fatal(err)
			}
			_, maskedValues, err := maskDataRow(
				context.Background(), dataRowPayload(tc.original), cols, mask.NewPathOverlay(store), nil,
			)
			if err != nil {
				t.Fatal(err)
			}
			if len(maskedValues) != 1 || !bytes.Equal(maskedValues[0], make([]byte, len(tc.original))) {
				t.Fatalf("confirmed label was not replaced with a type-valid zero value (fields=%d)", len(maskedValues))
			}
			t.Logf("REDACTED type=%s oid=%d before=synthetic_nonzero after=type_valid_zero_placeholder", tc.name, tc.oid)

			emptyStore := label.NewMemStore()
			_, preservedValues, err := maskDataRow(
				context.Background(), dataRowPayload(tc.original), cols, mask.NewPathOverlay(emptyStore), nil,
			)
			if err != nil {
				t.Fatal(err)
			}
			if len(preservedValues) != 1 || !bytes.Equal(preservedValues[0], before) {
				t.Fatalf("unlabeled value changed (got_len=%d want_len=%d)", len(preservedValues[0]), len(before))
			}
			t.Logf("PRESERVED type=%s oid=%d before=synthetic_nonzero after=identical_bytes", tc.name, tc.oid)
		})
	}
}

// TestRedactionBehaviorReport_PostgresBinaryStrictBoundary makes the unsupported-type boundary
// explicit: supported binary types are accepted, while an unknown binary column type is
// rejected by strict-mode RowDescription validation instead of being silently treated as masked.
func TestRedactionBehaviorReport_PostgresBinaryStrictBoundary(t *testing.T) {
	for _, oid := range []uint32{1082, 1083, 1114, 1184, 1186, 1266} {
		payload := rowDescriptionPayloadTyped([]string{"value"}, []uint32{oid})
		payload[len(payload)-1] = 1
		if err := validateTextRowDescription(payload); err != nil {
			t.Errorf("supported OID %d rejected: %v", oid, err)
		} else {
			t.Logf("STRICT_ACCEPTED supported_binary_oid=%d", oid)
		}
	}

	unsupportedOID := uint32(9999) // unknown type: no binary DataRow masking path.
	payload := rowDescriptionPayloadTyped([]string{"value"}, []uint32{unsupportedOID})
	payload[len(payload)-1] = 1
	if err := validateTextRowDescription(payload); err == nil {
		t.Fatalf("strict mode accepted unsupported binary OID %d", unsupportedOID)
	} else {
		t.Logf("STRICT_REJECTED unsupported_binary_oid=%d reason=%q", unsupportedOID, err.Error())
	}
}
