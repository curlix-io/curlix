package grpclistener

import (
	"encoding/binary"
	"errors"
	"unicode/utf8"

	"github.com/curlix-io/curlix/internal/mask"
)

// Schema-free protobuf response masking. Without a service descriptor
// the proxy cannot know field names, so it walks the wire format:
// length-delimited fields that hold printable UTF-8 are treated as
// strings and entity-masked; other length-delimited fields that parse
// as a nested message are walked recursively; configured field
// numbers are redacted outright at any depth. Opaque bytes that are
// neither text nor a nested message pass through unless strict
// masking is on, in which case the response is refused (fail closed)
// rather than forwarded uninspected. Unchanged fields keep their
// exact original bytes.

const (
	maxProtoDepth  = 32
	maxProtoFields = 100000
)

var errOpaqueField = errors.New("grpclistener: opaque length-delimited field cannot be inspected")

type protoMasker struct {
	masker  *mask.Local // nil: field-number redaction only
	fields  map[int]bool
	strict  bool
	budget  int
	changed int
}

// maskMessage masks one protobuf message. It returns the (possibly
// rewritten) bytes and how many values changed.
func (m *protoMasker) maskMessage(msg []byte) ([]byte, int, error) {
	m.budget = maxProtoFields
	m.changed = 0
	out, err := m.walk(msg, 0)
	return out, m.changed, err
}

func (m *protoMasker) walk(msg []byte, depth int) ([]byte, error) {
	if depth > maxProtoDepth {
		if m.strict {
			return nil, errOpaqueField
		}
		return msg, nil
	}
	var out []byte
	changed := false
	off := 0
	for off < len(msg) {
		m.budget--
		if m.budget < 0 {
			if m.strict {
				return nil, errOpaqueField
			}
			// Append the uninspected remainder verbatim.
			if changed {
				out = append(out, msg[off:]...)
				return out, nil
			}
			return msg, nil
		}
		start := off
		tag, n := binary.Uvarint(msg[off:])
		if n <= 0 {
			return nil, errOpaqueField
		}
		off += n
		fieldNum := int(tag >> 3)
		wireType := int(tag & 7)
		if fieldNum <= 0 || fieldNum > 536870911 {
			return nil, errOpaqueField
		}
		var value []byte // length-delimited payload, when wireType == 2
		switch wireType {
		case 0: // varint
			_, vn := binary.Uvarint(msg[off:])
			if vn <= 0 {
				return nil, errOpaqueField
			}
			off += vn
		case 1: // 64-bit
			if off+8 > len(msg) {
				return nil, errOpaqueField
			}
			off += 8
		case 5: // 32-bit
			if off+4 > len(msg) {
				return nil, errOpaqueField
			}
			off += 4
		case 2: // length-delimited
			length, vn := binary.Uvarint(msg[off:])
			if vn <= 0 {
				return nil, errOpaqueField
			}
			off += vn
			if length > uint64(len(msg)-off) {
				return nil, errOpaqueField
			}
			value = msg[off : off+int(length)]
			off += int(length)
		default:
			return nil, errOpaqueField
		}
		raw := msg[start:off]

		replacement, fieldChanged, err := m.maskField(fieldNum, wireType, msg[start:start+n], value, raw, depth)
		if err != nil {
			return nil, err
		}
		if fieldChanged {
			if !changed {
				out = append(out, msg[:start]...)
				changed = true
			}
			out = append(out, replacement...)
		} else if changed {
			out = append(out, raw...)
		}
	}
	if !changed {
		return msg, nil
	}
	return out, nil
}

// maskField returns the replacement encoding for one field when it
// changed. tagBytes is the original tag varint, preserved verbatim.
func (m *protoMasker) maskField(fieldNum, wireType int, tagBytes, value, raw []byte, depth int) ([]byte, bool, error) {
	if m.fields[fieldNum] {
		m.changed++
		switch wireType {
		case 2:
			return encodeLengthDelimited(tagBytes, []byte("[REDACTED]")), true, nil
		case 0:
			return append(append([]byte{}, tagBytes...), 0), true, nil
		case 1:
			return append(append([]byte{}, tagBytes...), make([]byte, 8)...), true, nil
		default: // 5
			return append(append([]byte{}, tagBytes...), make([]byte, 4)...), true, nil
		}
	}
	if wireType != 2 || len(value) == 0 {
		return nil, false, nil
	}
	if isPrintableText(value) {
		if m.masker == nil {
			return nil, false, nil
		}
		masked, err := m.masker.MaskText(string(value))
		if err != nil {
			// Detector unavailable: redact rather than leak.
			m.changed++
			return encodeLengthDelimited(tagBytes, []byte("[REDACTED]")), true, nil
		}
		if masked == string(value) {
			return nil, false, nil
		}
		m.changed++
		return encodeLengthDelimited(tagBytes, []byte(masked)), true, nil
	}
	// Not text: try a nested message. A strict-mode opaque field
	// (neither text nor message) refuses the whole response.
	nested, err := m.walk(value, depth+1)
	if err != nil {
		if m.strict {
			return nil, false, err
		}
		return nil, false, nil
	}
	if string(nested) == string(value) {
		// Parsed as a message but nothing changed — or it was packed
		// scalars that happen to parse; either way bytes are intact.
		// In strict mode a packed/opaque payload that parses only by
		// coincidence is still inspected field-by-field above, so
		// forwarding it is consistent.
		return nil, false, nil
	}
	return encodeLengthDelimited(tagBytes, nested), true, nil
}

func encodeLengthDelimited(tagBytes, value []byte) []byte {
	out := append([]byte{}, tagBytes...)
	var lenBuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenBuf[:], uint64(len(value)))
	out = append(out, lenBuf[:n]...)
	out = append(out, value...)
	return out
}

// isPrintableText reports whether b is valid UTF-8 with no control
// characters other than tab/newline/carriage-return.
func isPrintableText(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
		if r == 0x7f {
			return false
		}
	}
	return true
}
