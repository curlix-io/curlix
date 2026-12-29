package dispatch

// Redis work/events envelopes: byte-compatible with the backend
// (curlix.agent.redis_state sign_envelope/verify_envelope). Redis
// pub/sub is not authenticated, so every cross-process message travels in
// an HMAC-signed, short-lived envelope; receivers fail closed on unsigned,
// forged, expired, or wrong-purpose messages. Clean break: no unsigned
// compat path. Key material is the shared JWT_SECRET, domain-separated
// per purpose.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

const envelopeTTLSeconds = 300

func envelopeSecretUsable(secret string) bool {
	s := strings.TrimSpace(secret)
	if s == "" || s == "your-secret-key-change-in-production" || s == "UNCONFIGURED" {
		return false
	}
	return !strings.HasPrefix(strings.ToUpper(s), "UNCONFIGURED")
}

func envelopeKey(secret, purpose string) []byte {
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(secret)))
	mac.Write([]byte("curlix-redis-envelope-v1:" + purpose))
	return mac.Sum(nil)
}

// canonicalJSON renders v exactly like Python
// json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).
func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(t.String())
	case float64:
		b, err := json.Marshal(t)
		if err != nil {
			return err
		}
		buf.Write(b)
	case string:
		writeCanonicalString(buf, t)
	case []any:
		buf.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, e); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonical(buf, t[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		var generic any
		_ = dec.Decode(&generic) // bytes came from json.Marshal: always valid
		return writeCanonical(buf, generic)
	}
	return nil
}

func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		default:
			if r < 0x20 {
				const hexd = "0123456789abcdef"
				buf.WriteString(`\u00`)
				buf.WriteByte(hexd[byte(r)>>4])
				buf.WriteByte(hexd[byte(r)&0xf])
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

func decodeGeneric(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	err := dec.Decode(&v)
	return v, err
}

// signEnvelope serializes payload (raw JSON object) as a signed envelope
// for purpose. Returns "" when no usable secret is configured.
func (s *Service) signEnvelope(purpose string, payloadJSON string) string {
	if !envelopeSecretUsable(s.cfg.JWTSecret) {
		return ""
	}
	payload, err := decodeGeneric([]byte(payloadJSON))
	if err != nil {
		return ""
	}
	body := map[string]any{
		"v":       json.Number("1"),
		"purpose": purpose,
		"exp":     json.Number(int64String(time.Now().Unix() + envelopeTTLSeconds)),
		"payload": payload,
	}
	// body holds only JSON-decoded values and strings: canonicalJSON
	// cannot fail on it.
	canon, _ := canonicalJSON(body)
	mac := hmac.New(sha256.New, envelopeKey(s.cfg.JWTSecret, purpose))
	mac.Write(canon)
	body["sig"] = hex.EncodeToString(mac.Sum(nil))
	out, _ := canonicalJSON(body)
	return string(out)
}

func int64String(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// verifyEnvelope returns the payload JSON iff raw is a valid, unexpired
// envelope for purpose; otherwise "" (fail closed, never trust unsigned).
func (s *Service) verifyEnvelope(raw, purpose string) string {
	if !envelopeSecretUsable(s.cfg.JWTSecret) {
		return ""
	}
	generic, err := decodeGeneric([]byte(raw))
	if err != nil {
		return ""
	}
	env, ok := generic.(map[string]any)
	if !ok {
		return ""
	}
	if v, ok := env["v"].(json.Number); !ok || v.String() != "1" {
		return ""
	}
	if p, ok := env["purpose"].(string); !ok || p != purpose {
		return ""
	}
	sig, ok := env["sig"].(string)
	if !ok {
		return ""
	}
	payload, ok := env["payload"].(map[string]any)
	if !ok {
		return ""
	}
	expNum, ok := env["exp"].(json.Number)
	if !ok {
		return ""
	}
	exp, err := expNum.Int64()
	if err != nil || exp < time.Now().Unix() {
		return ""
	}
	body := map[string]any{
		"v":       json.Number("1"),
		"purpose": purpose,
		"exp":     expNum,
		"payload": payload,
	}
	canon, _ := canonicalJSON(body) // JSON-decoded values only: cannot fail
	mac := hmac.New(sha256.New, envelopeKey(s.cfg.JWTSecret, purpose))
	mac.Write(canon)
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(sig)) {
		return ""
	}
	out, _ := canonicalJSON(payload) // JSON-decoded values only: cannot fail
	return string(out)
}
