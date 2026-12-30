package mask

import (
	"encoding/hex"
	"strings"
	"testing"
)

// Positive and negative cases per wide recognizer. Negatives
// (bad checksum, missing context cue, placeholder) must pass
// through byte-identical when only that entity is enabled.
// All values are synthetic checksum examples.
func TestWideRecognizers(t *testing.T) {
	krPos := "880101" + "-" + "1234568"
	krBadCheck := "880101" + "-" + "1234569"
	krBadDate := "881301" + "-" + "1234568"
	cases := []struct{ entity, in, want string }{
		{"PRIVATE_KEY", "k -----BEGIN RSA PRIVATE KEY-----\nabc123\n-----END RSA PRIVATE KEY----- end", "k [REDACTED:PRIVATE_KEY] end"},
		{"PRIVATE_KEY", "k -----BEGIN PRIVATE KEY----- end", "k [REDACTED:PRIVATE_KEY] end"},
		{"PRIVATE_KEY", "k -----BEGIN CERTIFICATE----- end", "k -----BEGIN CERTIFICATE----- end"},
		{"JWT_TOKEN", "t eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c end", "t [REDACTED:JWT_TOKEN] end"},
		{"JWT_TOKEN", "t eyJ0eXAiOiJKV1QifQ.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c end", "t eyJ0eXAiOiJKV1QifQ.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c end"},
		{"AWS_ACCESS_KEY_ID", "k AKIAIOSFODNN7EXAMPLE end", "k [REDACTED:AWS_ACCESS_KEY_ID] end"},
		{"AWS_ACCESS_KEY_ID", "k ASIAIOSFODNN7EXAMPLE end", "k [REDACTED:AWS_ACCESS_KEY_ID] end"},
		{"AWS_ACCESS_KEY_ID", "k AKIA1111111111111111 end", "k AKIA1111111111111111 end"},
		{"AWS_ACCESS_KEY_ID", "k BKIAIOSFODNN7EXAMPLE end", "k BKIAIOSFODNN7EXAMPLE end"},
		{"API_KEY", "api_key = abc123def456ghi789jkl end", "api_key = [REDACTED:API_KEY] end"},
		{"API_KEY", `access-token: "abc123def456ghi789jkl" end`, `access-token: "[REDACTED:API_KEY]" end`},
		{"API_KEY", "k sk-1234567890abcdefghij1234 end", "k [REDACTED:API_KEY] end"},
		{"API_KEY", "api_key = short end", "api_key = short end"},
		{"API_KEY", "api_key = aaaaaaaaaaaaaaaa end", "api_key = aaaaaaaaaaaaaaaa end"},
		{"API_KEY", "token abc123def456ghi789jkl end", "token abc123def456ghi789jkl end"},
		{"BITCOIN_ADDRESS", "a 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa end", "a [REDACTED:BITCOIN_ADDRESS] end"},
		{"BITCOIN_ADDRESS", "a 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy end", "a [REDACTED:BITCOIN_ADDRESS] end"},
		{"BITCOIN_ADDRESS", "a bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 end", "a [REDACTED:BITCOIN_ADDRESS] end"},
		{"BITCOIN_ADDRESS", "a bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr end", "a [REDACTED:BITCOIN_ADDRESS] end"},
		{"BITCOIN_ADDRESS", "a 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb end", "a 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb end"},
		{"BITCOIN_ADDRESS", "a bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5 end", "a bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5 end"},
		{"ETHEREUM_ADDRESS", "a 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed end", "a [REDACTED:ETHEREUM_ADDRESS] end"},
		{"ETHEREUM_ADDRESS", "a 0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae end", "a [REDACTED:ETHEREUM_ADDRESS] end"},
		{"ETHEREUM_ADDRESS", "a 0xDE0B295669A9FD93D5F28D9EC85E40F4CB697BAE end", "a [REDACTED:ETHEREUM_ADDRESS] end"},
		{"ETHEREUM_ADDRESS", "a 0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed end", "a 0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed end"},
		{"ETHEREUM_ADDRESS", "a 0x0000000000000000000000000000000000000000 end", "a 0x0000000000000000000000000000000000000000 end"},
		{"VIN", "v 1HGCM82633A004352 end", "v [REDACTED:VIN] end"},
		{"VIN", "v 1HGCM826X3A004350 end", "v [REDACTED:VIN] end"},
		{"VIN", "v 1HGCM82643A004352 end", "v 1HGCM82643A004352 end"},
		{"SWIFT_BIC", "b DEUTDEFF end", "b [REDACTED:SWIFT_BIC] end"},
		{"SWIFT_BIC", "b DEUTDEFF500 end", "b [REDACTED:SWIFT_BIC] end"},
		{"SWIFT_BIC", "b DEUTXXFF end", "b DEUTXXFF end"},
		{"SWIFT_BIC", "b deutdeff end", "b deutdeff end"},
		{"GPS_COORDINATES", "at 37.7749, -122.4194 end", "at [REDACTED:GPS_COORDINATES] end"},
		{"GPS_COORDINATES", "at -33.8688,151.2093 end", "at [REDACTED:GPS_COORDINATES] end"},
		{"GPS_COORDINATES", "at 91.0000, 10.0000 end", "at 91.0000, 10.0000 end"},
		{"GPS_COORDINATES", "at 0.0000, 0.0000 end", "at 0.0000, 0.0000 end"},
		{"GPS_COORDINATES", "at 37.77, -122.42 end", "at 37.77, -122.42 end"},
		{"DATE_OF_BIRTH", "dob: 1990-05-17 end", "dob: [REDACTED:DATE_OF_BIRTH] end"},
		{"DATE_OF_BIRTH", "born May 17, 1990 end", "born [REDACTED:DATE_OF_BIRTH] end"},
		{"DATE_OF_BIRTH", "date of birth 05/17/1990 end", "date of birth [REDACTED:DATE_OF_BIRTH] end"},
		{"DATE_OF_BIRTH", "on 1990-05-17 end", "on 1990-05-17 end"},
		{"DATE_OF_BIRTH", "dob: 2999-01-01 end", "dob: 2999-01-01 end"},
		{"DATE_OF_BIRTH", "dob: 1899-01-01 end", "dob: 1899-01-01 end"},
		{"US_PASSPORT", "passport C12345678 end", "passport [REDACTED:US_PASSPORT] end"},
		{"US_PASSPORT", "U.S. passport number: 123456782 end", "U.S. passport number: [REDACTED:US_PASSPORT] end"},
		{"US_PASSPORT", "id C12345678 end", "id C12345678 end"},
		{"US_PASSPORT", "passport 123456789 end", "passport 123456789 end"},
		{"US_DRIVER_LICENSE", "driver license D1234567 end", "driver license [REDACTED:US_DRIVER_LICENSE] end"},
		{"US_DRIVER_LICENSE", "DL: AB-123456 end", "DL: [REDACTED:US_DRIVER_LICENSE] end"},
		{"US_DRIVER_LICENSE", "id D1234567 end", "id D1234567 end"},
		{"US_DRIVER_LICENSE", "driver license ABCDEF end", "driver license ABCDEF end"},
		{"UK_NHS_NUMBER", "n 943 476 5870 end", "n [REDACTED:UK_NHS_NUMBER] end"},
		{"UK_NHS_NUMBER", "n 9434765870 end", "n [REDACTED:UK_NHS_NUMBER] end"},
		{"UK_NHS_NUMBER", "n 943 476 5871 end", "n 943 476 5871 end"},
		{"UK_NHS_NUMBER", "n 9999999999 end", "n 9999999999 end"},
		{"UK_NHS_NUMBER", "n 1000000010 end", "n 1000000010 end"},
		{"ES_NIF", "n 12345678Z end", "n [REDACTED:ES_NIF] end"},
		{"ES_NIF", "n X1234567L end", "n [REDACTED:ES_NIF] end"},
		{"ES_NIF", "n 12345678A end", "n 12345678A end"},
		{"IN_AADHAAR", "n 2345 6789 0124 end", "n [REDACTED:IN_AADHAAR] end"},
		{"IN_AADHAAR", "n 234567890124 end", "n [REDACTED:IN_AADHAAR] end"},
		{"IN_AADHAAR", "n 2345 6789 0125 end", "n 2345 6789 0125 end"},
		{"IN_PAN", "n ABCPP1234F end", "n [REDACTED:IN_PAN] end"},
		{"IN_PAN", "n ABCZP1234F end", "n ABCZP1234F end"},
		{"AU_TFN", "n 123 456 782 end", "n [REDACTED:AU_TFN] end"},
		{"AU_TFN", "n 12345679 end", "n [REDACTED:AU_TFN] end"},
		{"AU_TFN", "n 123 456 783 end", "n 123 456 783 end"},
		{"CA_SIN", "n 130 692 544 end", "n [REDACTED:CA_SIN] end"},
		{"CA_SIN", "n 212-345-672 end", "n [REDACTED:CA_SIN] end"},
		{"CA_SIN", "n 130 692 545 end", "n 130 692 545 end"},
		{"DE_TAX_ID", "n 12345678903 end", "n [REDACTED:DE_TAX_ID] end"},
		{"DE_TAX_ID", "n 12 345 678 903 end", "n [REDACTED:DE_TAX_ID] end"},
		{"DE_TAX_ID", "n 10000000000 end", "n [REDACTED:DE_TAX_ID] end"},
		{"DE_TAX_ID", "n 12345678904 end", "n 12345678904 end"},
		{"DE_TAX_ID", "n 02345678903 end", "n 02345678903 end"},
		{"FR_INSEE", "n 180017512345660 end", "n [REDACTED:FR_INSEE] end"},
		{"FR_INSEE", "n 1 80 01 75 123 456 60 end", "n [REDACTED:FR_INSEE] end"},
		{"FR_INSEE", "n 180012A12345620 end", "n [REDACTED:FR_INSEE] end"},
		{"FR_INSEE", "n 180017512345661 end", "n 180017512345661 end"},
		{"BR_CPF", "n 529.982.247-25 end", "n [REDACTED:BR_CPF] end"},
		{"BR_CPF", "n 52998224725 end", "n [REDACTED:BR_CPF] end"},
		{"BR_CPF", "n 529.982.247-26 end", "n 529.982.247-26 end"},
		{"BR_CPF", "n 11111111111 end", "n 11111111111 end"},
		{"BR_CNPJ", "n 11.222.333/0001-81 end", "n [REDACTED:BR_CNPJ] end"},
		{"BR_CNPJ", "n 11222333000181 end", "n [REDACTED:BR_CNPJ] end"},
		{"BR_CNPJ", "n 11.222.333/0001-82 end", "n 11.222.333/0001-82 end"},
		{"MX_CURP", "n GARC850101HDFRRN09 end", "n [REDACTED:MX_CURP] end"},
		{"MX_CURP", "n GARC850101HDFRRN08 end", "n GARC850101HDFRRN08 end"},
		{"MX_CURP", "n GARC851301HDFRRN09 end", "n GARC851301HDFRRN09 end"},
		{"MX_CURP", "n GARC850101HXXRRN09 end", "n GARC850101HXXRRN09 end"},
		{"JP_MYNUMBER", "n 1234 5678 9018 end", "n [REDACTED:JP_MYNUMBER] end"},
		{"JP_MYNUMBER", "n 100000000030 end", "n [REDACTED:JP_MYNUMBER] end"},
		{"JP_MYNUMBER", "n 1234 5678 9019 end", "n 1234 5678 9019 end"},
		{"KR_RRN", "n " + krPos + " end", "n [REDACTED:KR_RRN] end"},
		{"KR_RRN", "n " + krBadCheck + " end", "n " + krBadCheck + " end"},
		{"KR_RRN", "n " + krBadDate + " end", "n " + krBadDate + " end"},
		{"SG_NRIC", "n S1234567D end", "n [REDACTED:SG_NRIC] end"},
		{"SG_NRIC", "n T1234567J end", "n [REDACTED:SG_NRIC] end"},
		{"SG_NRIC", "n F1234567N end", "n [REDACTED:SG_NRIC] end"},
		{"SG_NRIC", "n G1234567X end", "n [REDACTED:SG_NRIC] end"},
		{"SG_NRIC", "n S1234567A end", "n S1234567A end"},
		{"ZA_ID_NUMBER", "n 8001015009087 end", "n [REDACTED:ZA_ID_NUMBER] end"},
		{"ZA_ID_NUMBER", "n 8001015009088 end", "n 8001015009088 end"},
		{"ZA_ID_NUMBER", "n 8013015009087 end", "n 8013015009087 end"},
		{"PL_PESEL", "n 44051401359 end", "n [REDACTED:PL_PESEL] end"},
		{"PL_PESEL", "n 44251401355 end", "n [REDACTED:PL_PESEL] end"},
		{"PL_PESEL", "n 44851401353 end", "n [REDACTED:PL_PESEL] end"},
		{"PL_PESEL", "n 44451401351 end", "n [REDACTED:PL_PESEL] end"},
		{"PL_PESEL", "n 44651401357 end", "n [REDACTED:PL_PESEL] end"},
		{"PL_PESEL", "n 44051401358 end", "n 44051401358 end"},
		{"PL_PESEL", "n 44131401350 end", "n 44131401350 end"},
		{"IT_FISCAL_CODE", "n RSSMRA80A01H501U end", "n [REDACTED:IT_FISCAL_CODE] end"},
		{"IT_FISCAL_CODE", "n RSSMRA80A01H501A end", "n RSSMRA80A01H501A end"},
		{"IT_FISCAL_CODE", "n RSSMRA80A32H501U end", "n RSSMRA80A32H501U end"},
		{"NL_BSN", "n 123456782 end", "n [REDACTED:NL_BSN] end"},
		{"NL_BSN", "n 123456783 end", "n 123456783 end"},
		{"SE_PERSONNUMMER", "n 640823-3234 end", "n [REDACTED:SE_PERSONNUMMER] end"},
		{"SE_PERSONNUMMER", "n 19640823-3234 end", "n [REDACTED:SE_PERSONNUMMER] end"},
		{"SE_PERSONNUMMER", "n 640883-3231 end", "n [REDACTED:SE_PERSONNUMMER] end"},
		{"SE_PERSONNUMMER", "n 640823+3234 end", "n [REDACTED:SE_PERSONNUMMER] end"},
		{"SE_PERSONNUMMER", "n 640823-3235 end", "n 640823-3235 end"},
		{"SE_PERSONNUMMER", "n 641323-3234 end", "n 641323-3234 end"},
	}
	for _, c := range cases {
		l := NewLocal(LocalConfig{Entities: []string{c.entity}})
		got, err := l.MaskText(c.in)
		if err != nil {
			t.Fatalf("%s %q: %v", c.entity, c.in, err)
		}
		if got != c.want {
			t.Errorf("%s %q = %q, want %q", c.entity, c.in, got, c.want)
		}
	}
}

// Wide types are opt-in: the default set must not mask them, and
// a specific type wins its span over a generic one when both run.
func TestWideOptInAndOverlap(t *testing.T) {
	l := NewLocal(LocalConfig{})
	got, err := l.MaskText("vin 1HGCM82633A004352 bic DEUTDEFF nhs 943 476 5870")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "REDACTED:VIN") || strings.Contains(got, "REDACTED:SWIFT") ||
		strings.Contains(got, "REDACTED:UK_NHS") {
		t.Fatalf("wide type masked by default set: %q", got)
	}
	l = NewLocal(LocalConfig{Entities: []string{"CRYPTO", "BITCOIN_ADDRESS", "DATE_TIME", "DATE_OF_BIRTH"}})
	got, err = l.MaskText("a 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa dob: 1990-05-17")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "[REDACTED:BITCOIN_ADDRESS]") || !strings.Contains(got, "[REDACTED:DATE_OF_BIRTH]") {
		t.Fatalf("specific type must win span: %q", got)
	}
	for _, e := range PatternEntities {
		if err := ValidateEntities([]string{e}, nil); err != nil {
			t.Errorf("ValidateEntities(%s): %v", e, err)
		}
	}
	if len(LocalEntities()) != 45 {
		t.Fatalf("LocalEntities = %d, want 45", len(LocalEntities()))
	}
}

func TestWideValidatorBranches(t *testing.T) {
	if validJWT("eyJhbGciOiJIUzI1NiJ9") || validJWT("eyJ!.aaaa.bbbb") {
		t.Error("malformed JWT accepted")
	}
	if !validAPIKey(strings.Repeat("ab", 20)) {
		t.Error("long letter-only key rejected")
	}
	if validGPS("x, y") || validGPS("37.7749") {
		t.Error("malformed GPS accepted")
	}
	if validBTCBase58("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfN0") {
		t.Error("base58 with invalid char accepted")
	}
	if validBTCBase58("mkHS9ne12qx9pS9VojpwU5xtRd4T7X7ZUt") {
		t.Error("testnet-version address accepted as mainnet")
	}
	if validBTCBech32("bc1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq") ||
		validBTCBech32("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t") ||
		validBTCBech32("bc1q") {
		t.Error("invalid bech32 accepted")
	}
	if validFRINSEE("180137512345660") {
		t.Error("FR month 13 accepted")
	}
	if !validFRINSEE("180012B12345647") {
		t.Error("FR 2B rejected")
	}
	if validSEPerson("19641323-3234") {
		t.Error("SE month 13 accepted")
	}
	if validNLBSN("111111111") || validSIN("046454286") {
		t.Error("placeholder/zero-prefix accepted")
	}
	if luhnValid("12a45") || validDOB("2026-13-01") || validJWT("bm90IGpzb24.aaaa.bbbb") {
		t.Error("malformed value accepted")
	}
	if validFRINSEE("18001XX12345660") || validCNPJ("11111111111111") ||
		validMyNumber("000000000000") || validMyNumber("111111111111") ||
		validPESEL("44253201350") || validBTCBech32("bc1q!qqqqqqqqqqqq") {
		t.Error("invalid identifier accepted")
	}
	sum := keccak256(nil)
	if hex.EncodeToString(sum[:]) != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470" {
		t.Fatalf("keccak256 empty = %x", sum)
	}
	long := keccak256([]byte(strings.Repeat("a", 300)))
	if hex.EncodeToString(long[:]) == hex.EncodeToString(sum[:]) {
		t.Fatal("keccak256 long input collided with empty")
	}
}
