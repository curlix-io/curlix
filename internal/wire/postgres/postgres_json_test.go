package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/curlix-io/curlix/internal/mask"
	"github.com/curlix-io/curlix/internal/wire"
)

type jsonEmailMasker struct{}

func (jsonEmailMasker) MaskRow(_ context.Context, cols []mask.Column, row [][]byte) ([][]byte, error) {
	for i := range row {
		if i < len(cols) && cols[i].FreeText && row[i] != nil {
			row[i] = bytes.ReplaceAll(row[i], []byte("alice@example.com"), []byte("[redacted]"))
		}
	}
	return row, nil
}

func TestPostgresJSONAndJSONBTextResultsAreMaskable(t *testing.T) {
	for _, oid := range []uint32{114, 3802} {
		t.Run(map[uint32]string{114: "json", 3802: "jsonb"}[oid], func(t *testing.T) {
			cols := parseRowDescription(context.Background(), rowDescriptionPayloadTyped([]string{"payload"}, []uint32{oid}), nil)
			if len(cols) != 1 || !cols[0].Text || !cols[0].FreeText || cols[0].TypeKind != mask.TypeKindJSON {
				t.Fatalf("JSON column metadata not eligible for safe content masking: %+v", cols)
			}
			input := []byte(`{"email":"alice@example.com","active":true}`)
			out, values, err := maskDataRow(context.Background(), dataRowPayload(input), cols, jsonEmailMasker{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !json.Valid(values[0]) || bytes.Contains(values[0], []byte("alice@example.com")) || !bytes.Contains(values[0], []byte("[redacted]")) {
				t.Fatalf("expected valid JSON with email redacted, got %q", values[0])
			}
			if len(out) == 0 {
				t.Fatal("expected encoded DataRow")
			}
			t.Logf("REDACTED postgres-json format=text type=%d field=email", oid)
		})
	}
}

func TestPostgresJSONAndJSONBBinaryResultsAreMaskable(t *testing.T) {
	for _, oid := range []uint32{114, 3802} {
		t.Run(map[uint32]string{114: "json", 3802: "jsonb"}[oid], func(t *testing.T) {
			cols := []mask.Column{{Name: "payload", Text: true, FreeText: true, BinaryFormat: true, TypeOID: oid, TypeKind: mask.TypeKindJSON}}
			input := []byte(`{"email":"alice@example.com","active":true}`)
			wireValue := input
			if oid == 3802 {
				wireValue = append([]byte{1}, input...)
			}
			out, values, err := maskDataRow(context.Background(), dataRowPayload(wireValue), cols, jsonEmailMasker{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if oid == 3802 {
				if len(values[0]) == 0 || values[0][0] != 1 {
					t.Fatalf("jsonb version byte was not preserved: %v", values[0])
				}
				values[0] = values[0][1:]
			}
			if !json.Valid(values[0]) || bytes.Contains(values[0], []byte("alice@example.com")) || !bytes.Contains(values[0], []byte("[redacted]")) {
				t.Fatalf("expected valid binary JSON with email redacted, got %q", values[0])
			}
			if len(out) == 0 {
				t.Fatal("expected encoded DataRow")
			}
			t.Logf("REDACTED postgres-json format=binary type=%d field=email", oid)
		})
	}
}

func TestPostgresBinaryJSONUnchangedValuePreservesOriginalEncoding(t *testing.T) {
	for _, oid := range []uint32{114, 3802} {
		cols := []mask.Column{{Name: "payload", Text: true, FreeText: true, BinaryFormat: true, TypeOID: oid, TypeKind: mask.TypeKindJSON}}
		input := []byte(`{"active":true}`)
		wireValue := input
		if oid == 3802 {
			wireValue = append([]byte{1}, input...)
		}
		out, _, err := maskDataRow(context.Background(), dataRowPayload(wireValue), cols, mask.Noop{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(out, wireValue) {
			t.Fatalf("unchanged binary JSON OID %d did not preserve original wire bytes", oid)
		}
		t.Logf("PRESERVED postgres-json format=binary type=%d unchanged-value", oid)
	}
}

func TestPostgresBinaryJSONRejectsInvalidEncodingAndInvalidMaskedJSON(t *testing.T) {
	cols := []mask.Column{{Name: "payload", Text: true, FreeText: true, BinaryFormat: true, TypeOID: 3802, TypeKind: mask.TypeKindJSON}}
	if _, _, err := maskDataRow(context.Background(), dataRowPayload([]byte{2, '{', '}'}), cols, mask.Noop{}, nil); err == nil {
		t.Fatal("expected unsupported jsonb version to be rejected")
	}
	if _, _, err := maskDataRow(context.Background(), dataRowPayload(append([]byte{1}, []byte(`{"x":1}`)...)), cols, invalidJSONMasker{}, nil); err == nil {
		t.Fatal("expected invalid masked JSON to be rejected")
	}
}

type invalidJSONMasker struct{}

func (invalidJSONMasker) MaskRow(_ context.Context, _ []mask.Column, row [][]byte) ([][]byte, error) {
	row[0] = []byte("[redacted]")
	return row, nil
}

func TestStrictRowDescriptionAcceptsBinaryJSONTypes(t *testing.T) {
	for _, oid := range []uint32{114, 3802} {
		payload := rowDescriptionPayloadTyped([]string{"payload"}, []uint32{oid})
		binary.BigEndian.PutUint16(payload[len(payload)-2:], 1)
		if err := validateTextRowDescription(payload); err != nil {
			t.Fatalf("strict mode should accept binary JSON OID %d: %v", oid, err)
		}
		t.Logf("STRICT_ACCEPTED postgres-json type=%d binary-format", oid)
	}
}

func TestStrictModeRejectsMalformedBinaryJSONBResult(t *testing.T) {
	rowDescription := rowDescriptionPayloadTyped([]string{"payload"}, []uint32{3802})
	binary.BigEndian.PutUint16(rowDescription[len(rowDescription)-2:], 1)
	server := new(bytes.Buffer)
	writeRaw := func(typ byte, payload []byte) {
		var header [5]byte
		header[0] = typ
		binary.BigEndian.PutUint32(header[1:], uint32(len(payload)+4))
		server.Write(header[:])
		server.Write(payload)
	}
	writeRaw('T', rowDescription)
	writeRaw('D', dataRowPayload([]byte{2, '{', '}'}))
	client := new(bytes.Buffer)
	err := pipeBackendWithStrict(context.Background(), bytes.NewReader(server.Bytes()), client, mask.Noop{}, wire.NoopRecorder{}, nil, nil, true)
	if err == nil {
		t.Fatal("strict mode must reject malformed binary JSONB rather than forwarding it")
	}
	if bytes.Contains(client.Bytes(), []byte{2, '{', '}'}) {
		t.Fatal("malformed JSONB payload must not reach the client in strict mode")
	}
	t.Log("STRICT_REJECTED postgres-jsonb invalid-version")
}
