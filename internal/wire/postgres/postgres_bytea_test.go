package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/pathlabel/label"
)

func TestPostgresByteaBinaryFormatSupportsConfirmedLabelMasking(t *testing.T) {
	payload := rowDescriptionPayloadFull([]string{"attachment"}, []uint32{42}, []int16{1}, []uint32{17})
	binary.BigEndian.PutUint16(payload[len(payload)-2:], 1)
	cols := parseRowDescription(context.Background(), payload, func(_ context.Context, tableOID uint32, attnum int16) (string, string) {
		if tableOID == 42 && attnum == 1 {
			return "org1:postgres:documents", "attachment"
		}
		return "", ""
	})
	if len(cols) != 1 || !cols[0].Text || cols[0].FreeText || cols[0].TypeKind != mask.TypeKindBytes || !cols[0].BinaryFormat {
		t.Fatalf("bytea binary metadata is not eligible for typed label masking: %+v", cols)
	}
	if err := validateTextRowDescription(payload); err != nil {
		t.Fatalf("strict mode should accept binary bytea: %v", err)
	}
	store := label.NewMemStore()
	if err := store.Put(context.Background(), label.Label{
		ObjectID: "org1:postgres:documents", FieldPath: "attachment",
		MatchMode: label.MatchPath, Category: "binary_attachment",
		Profile: "full_redact", Source: label.SourceManual,
	}); err != nil {
		t.Fatal(err)
	}
	masked, values, err := maskDataRow(context.Background(), dataRowPayload([]byte{0, 1, 2, 255}), cols, mask.NewPathOverlay(store), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 1 || values[0] == nil || len(values[0]) != 0 {
		t.Fatalf("expected non-NULL empty bytea placeholder, got %#v", values)
	}
	if !bytes.Equal(masked, dataRowPayload([]byte{})) {
		t.Fatalf("expected valid zero-length binary bytea DataRow, got %v", masked)
	}
	t.Log("REDACTED postgres-bytea format=binary confirmed-label")
	t.Log("STRICT_ACCEPTED postgres-bytea type=17 binary-format")
}

func TestPostgresByteaBinaryWithoutLabelPreservesOriginalBytes(t *testing.T) {
	cols := []mask.Column{{Name: "attachment", Text: true, BinaryFormat: true, TypeOID: 17, TypeKind: mask.TypeKindBytes}}
	input := []byte{0, 1, 2, 255}
	out, values, err := maskDataRow(context.Background(), dataRowPayload(input), cols, mask.Noop{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(values[0], input) || !bytes.Equal(out, dataRowPayload(input)) {
		t.Fatal("unlabeled bytea must remain byte-for-byte unchanged")
	}
	t.Log("PRESERVED postgres-bytea format=binary unlabeled")
}

type byteaDetectorGuard struct{}

func (byteaDetectorGuard) MaskRow(_ context.Context, cols []mask.Column, row [][]byte) ([][]byte, error) {
	for _, col := range cols {
		if col.FreeText {
			return nil, errProtocol
		}
	}
	return row, nil
}

func TestPostgresByteaTextFormatSupportsConfirmedLabelWithoutContentDetection(t *testing.T) {
	payload := rowDescriptionPayloadFull([]string{"attachment"}, []uint32{42}, []int16{1}, []uint32{17})
	cols := parseRowDescription(context.Background(), payload, func(_ context.Context, tableOID uint32, attnum int16) (string, string) {
		if tableOID == 42 && attnum == 1 {
			return "org1:postgres:documents", "attachment"
		}
		return "", ""
	})
	if len(cols) != 1 || !cols[0].Text || cols[0].FreeText || cols[0].TypeKind != mask.TypeKindBytes || cols[0].BinaryFormat {
		t.Fatalf("bytea text metadata is not eligible for typed label masking: %+v", cols)
	}
	if err := validateTextRowDescription(payload); err != nil {
		t.Fatalf("strict mode should accept text bytea: %v", err)
	}
	store := label.NewMemStore()
	if err := store.Put(context.Background(), label.Label{
		ObjectID: "org1:postgres:documents", FieldPath: "attachment",
		MatchMode: label.MatchPath, Category: "binary_attachment",
		Profile: "full_redact", Source: label.SourceManual,
	}); err != nil {
		t.Fatal(err)
	}
	out, values, err := maskDataRow(context.Background(), dataRowPayload([]byte("opaque\x00payload")), cols, mask.NewPathOverlay(store), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 1 || values[0] == nil || len(values[0]) != 0 || !bytes.Equal(out, dataRowPayload([]byte{})) {
		t.Fatalf("expected valid empty text-format bytea replacement, got values=%#v out=%v", values, out)
	}
	if _, _, err := maskDataRow(context.Background(), dataRowPayload([]byte("opaque")), cols, byteaDetectorGuard{}, nil); err != nil {
		t.Fatalf("opaque bytea must not be sent to content detection: %v", err)
	}
	t.Log("REDACTED postgres-bytea format=text confirmed-label")
	t.Log("PRESERVED postgres-bytea content-detector=skipped")
}
