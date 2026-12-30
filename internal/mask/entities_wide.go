package mask

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/bits"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Wide recognizers: opt-in entity types beyond the default set.
// Every type here is detected in-process with a format pattern plus
// a checksum or structural validator where the identifier defines
// one; types with no checksum (passport, driver license, date of
// birth, generic API key) require an explicit context cue in the
// text, so a bare number is never masked as one of them. None of
// these types is in the default set; listing one in entities opts
// in. Validators reject on any doubt (fail closed for masking
// precision: an invalid checksum is not masked as that type, and
// strict-mode column/path rules remain the guarantee for fields
// known to hold the value).

var (
	rePrivateKey = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----(?:[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----)?`)
	reJWT        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reAWSKey     = regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`)
	reAPIKeyCtx  = regexp.MustCompile(`(?i)\b(?:api[_-]?key|access[_-]?token|secret[_-]?key|auth[_-]?token)\b\s*[:=]\s*["']?([A-Za-z0-9][A-Za-z0-9_\-./+=]{15,127})`)
	reAPIKeyPfx  = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}\b`)
	reBTCBech32  = regexp.MustCompile(`\bbc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,71}\b`)
	reBTCBase58  = regexp.MustCompile(`\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b`)
	reETH        = regexp.MustCompile(`\b0x[0-9a-fA-F]{40}\b`)
	reVIN        = regexp.MustCompile(`\b[A-HJ-NPR-Z0-9]{17}\b`)
	reSWIFT      = regexp.MustCompile(`\b[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b`)
	reGPS        = regexp.MustCompile(`[+-]?\d{1,2}\.\d{4,},\s*[+-]?\d{1,3}\.\d{4,}`)
	reDOB        = regexp.MustCompile(`(?i)\b(?:date of birth|dob|born(?: on)?)\b\s*[:#]?\s*(\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{4}|(?:January|February|March|April|May|June|July|August|September|October|November|December) \d{1,2}, \d{4}|\d{1,2} (?:January|February|March|April|May|June|July|August|September|October|November|December) \d{4})`)
	rePassport   = regexp.MustCompile(`(?i)\b(?:u\.?s\.?\s+)?passport\b\s*(?:no\.?|number|#)?\s*[:#]?\s*([A-Z][0-9]{8}|[0-9]{9})\b`)
	reDriverLic  = regexp.MustCompile(`(?i)\b(?:driver'?s?\s+licen[cs]e|dl)\b\s*(?:no\.?|number|#)?\s*[:#]?\s*([A-Z0-9][A-Z0-9-]{4,14}[A-Z0-9])\b`)
	reNHS        = regexp.MustCompile(`\b\d{3} \d{3} \d{4}\b|\b\d{10}\b`)
	reESNIF      = regexp.MustCompile(`\b(?:\d{8}|[XYZ]\d{7})[A-Z]\b`)
	reAadhaar    = regexp.MustCompile(`\b[2-9]\d{3} \d{4} \d{4}\b|\b[2-9]\d{11}\b`)
	rePAN        = regexp.MustCompile(`\b[A-Z]{5}\d{4}[A-Z]\b`)
	reTFN        = regexp.MustCompile(`\b\d{3} \d{3} \d{3}\b|\b\d{8,9}\b`)
	reSIN        = regexp.MustCompile(`\b\d{3}[ -]\d{3}[ -]\d{3}\b|\b\d{9}\b`)
	reDETax      = regexp.MustCompile(`\b\d{2} \d{3} \d{3} \d{3}\b|\b\d{11}\b`)
	reFRINSEE    = regexp.MustCompile(`\b[12] \d{2} \d{2} (?:\d{2}|2[AB]) \d{3} \d{3} \d{2}\b|\b[12]\d{4}(?:\d{2}|2[AB])\d{8}\b`)
	reCPF        = regexp.MustCompile(`\b\d{3}\.\d{3}\.\d{3}-\d{2}\b|\b\d{11}\b`)
	reCNPJ       = regexp.MustCompile(`\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b|\b\d{14}\b`)
	reCURP       = regexp.MustCompile(`\b[A-Z]{4}\d{6}[HM][A-Z]{5}[A-Z0-9]\d\b`)
	reMyNumber   = regexp.MustCompile(`\b\d{4} \d{4} \d{4}\b|\b\d{12}\b`)
	reKRRRN      = regexp.MustCompile(`\b\d{6}-[1-8]\d{6}\b`)
	reSGNRIC     = regexp.MustCompile(`\b[STFG]\d{7}[A-Z]\b`)
	reZAID       = regexp.MustCompile(`\b\d{13}\b`)
	rePESEL      = regexp.MustCompile(`\b\d{11}\b`)
	reITFiscal   = regexp.MustCompile(`\b[A-Z]{6}\d{2}[A-EHLMPRST]\d{2}[A-Z]\d{3}[A-Z]\b`)
	reNLBSN      = regexp.MustCompile(`\b\d{9}\b`)
	reSEPerson   = regexp.MustCompile(`\b(?:\d{6}[-+]\d{4}|\d{8}[-]?\d{4})\b`)
)

// wideDetectors run before the base detectors so a checksum-valid
// specific type wins the span over a generic type (card, crypto,
// date) when both are enabled.
var wideDetectors = []localDetector{
	{entity: "PRIVATE_KEY", re: rePrivateKey},
	{entity: "JWT_TOKEN", re: reJWT, valid: validJWT},
	{entity: "AWS_ACCESS_KEY_ID", re: reAWSKey, valid: validAWSKey},
	{entity: "API_KEY", re: reAPIKeyCtx, valid: validAPIKey, group: 1},
	{entity: "API_KEY", re: reAPIKeyPfx, valid: validAPIKey},
	{entity: "BITCOIN_ADDRESS", re: reBTCBech32, valid: validBTCBech32},
	{entity: "BITCOIN_ADDRESS", re: reBTCBase58, valid: validBTCBase58},
	{entity: "ETHEREUM_ADDRESS", re: reETH, valid: validETH},
	{entity: "VIN", re: reVIN, valid: validVIN},
	{entity: "SWIFT_BIC", re: reSWIFT, valid: validSWIFT},
	{entity: "GPS_COORDINATES", re: reGPS, valid: validGPS},
	{entity: "DATE_OF_BIRTH", re: reDOB, valid: validDOB, group: 1},
	{entity: "US_PASSPORT", re: rePassport, valid: validUSPassport, group: 1},
	{entity: "US_DRIVER_LICENSE", re: reDriverLic, valid: validDriverLicense, group: 1},
	{entity: "UK_NHS_NUMBER", re: reNHS, valid: validNHS},
	{entity: "ES_NIF", re: reESNIF, valid: validESNIF},
	{entity: "IN_AADHAAR", re: reAadhaar, valid: validAadhaar},
	{entity: "IN_PAN", re: rePAN, valid: validPAN},
	{entity: "AU_TFN", re: reTFN, valid: validTFN},
	{entity: "CA_SIN", re: reSIN, valid: validSIN},
	{entity: "DE_TAX_ID", re: reDETax, valid: validDETax},
	{entity: "FR_INSEE", re: reFRINSEE, valid: validFRINSEE},
	{entity: "BR_CPF", re: reCPF, valid: validCPF},
	{entity: "BR_CNPJ", re: reCNPJ, valid: validCNPJ},
	{entity: "MX_CURP", re: reCURP, valid: validCURP},
	{entity: "JP_MYNUMBER", re: reMyNumber, valid: validMyNumber},
	{entity: "KR_RRN", re: reKRRRN, valid: validKRRRN},
	{entity: "SG_NRIC", re: reSGNRIC, valid: validSGNRIC},
	{entity: "ZA_ID_NUMBER", re: reZAID, valid: validZAID},
	{entity: "PL_PESEL", re: rePESEL, valid: validPESEL},
	{entity: "IT_FISCAL_CODE", re: reITFiscal, valid: validITFiscal},
	{entity: "NL_BSN", re: reNLBSN, valid: validNLBSN},
	{entity: "SE_PERSONNUMMER", re: reSEPerson, valid: validSEPerson},
}

func stripSep(s string) string {
	return strings.NewReplacer(" ", "", "-", "", ".", "", "/", "").Replace(s)
}

func allSame(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			return false
		}
	}
	return len(s) > 0
}

// luhnValid checks the Luhn checksum over a digit string.
func luhnValid(d string) bool {
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if n < 0 || n > 9 {
			return false
		}
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return len(d) > 0 && sum%10 == 0
}

func validYMD(y, m, d int) bool {
	if m < 1 || m > 12 || d < 1 || d > 31 {
		return false
	}
	t := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
	return t.Year() == y && int(t.Month()) == m && t.Day() == d
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// --- context-cued types (no checksum exists) ---

func validUSPassport(s string) bool {
	// 9 digits (book/card) or letter + 8 digits (newer books).
	// The context cue is in the pattern; reject placeholder runs.
	return !allSame(s) && s != "123456789"
}

func validDriverLicense(s string) bool {
	digits, letters := 0, 0
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'A' && c <= 'Z':
			letters++
		}
	}
	// State formats vary; the context cue plus a digit-bearing
	// 6-16 character token is the honest structural check.
	return digits >= 3 && digits+letters >= 6 && !allSame(stripSep(s))
}

func validDOB(s string) bool {
	if !validDateTime(s) {
		return false
	}
	year := 0
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == '-' || r == '/' || r == ' ' || r == ',' }) {
		if len(f) == 4 {
			if n, err := strconv.Atoi(f); err == nil {
				year = n
			}
		}
	}
	return year >= 1900 && year <= time.Now().Year()
}

func validAPIKey(s string) bool {
	if allSame(s) {
		return false
	}
	letters, digits := false, false
	for _, c := range s {
		letters = letters || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		digits = digits || (c >= '0' && c <= '9')
	}
	return letters && (digits || len(s) >= 32)
}

func validJWT(s string) bool {
	if strings.Count(s, ".") != 2 {
		return false
	}
	head := strings.SplitN(s, ".", 2)[0]
	raw, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil {
		return false
	}
	var claims map[string]any
	if json.Unmarshal(raw, &claims) != nil {
		return false
	}
	alg, ok := claims["alg"].(string)
	return ok && alg != ""
}

func validAWSKey(s string) bool {
	// AKIA/ASIA/ABIA/ACCA prefix is in the pattern; the remaining
	// 16 chars are base32-ish. Reject placeholder runs.
	return !allSame(s[4:])
}

// --- checksum national identifiers ---

func validNHS(s string) bool {
	d := stripSep(s)
	sum := 0
	for i := 0; i < 9; i++ {
		sum += int(d[i]-'0') * (10 - i)
	}
	check := 11 - sum%11
	if check == 10 {
		return false
	}
	if check == 11 {
		check = 0
	}
	return int(d[9]-'0') == check && !allSame(d)
}

func validESNIF(s string) bool {
	const letters = "TRWAGMYFPDXBNJZSQVHLCKE"
	num := s[:8]
	if s[0] == 'X' || s[0] == 'Y' || s[0] == 'Z' {
		num = string(rune('0'+strings.IndexByte("XYZ", s[0]))) + s[1:8]
	}
	return letters[atoi(num)%23] == s[8]
}

var (
	verhoeffD = [10][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
		{2, 3, 4, 0, 1, 7, 8, 9, 5, 6}, {3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
		{4, 0, 1, 2, 3, 9, 5, 6, 7, 8}, {5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
		{6, 5, 9, 8, 7, 1, 0, 4, 3, 2}, {7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
		{8, 7, 6, 5, 9, 3, 2, 1, 0, 4}, {9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
	}
	verhoeffP = [8][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
		{5, 8, 0, 3, 7, 9, 6, 1, 4, 2}, {8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
		{9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
		{2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
	}
)

func validAadhaar(s string) bool {
	d := stripSep(s)
	c := 0
	for i := 0; i < len(d); i++ {
		c = verhoeffD[c][verhoeffP[i%8][int(d[len(d)-1-i]-'0')]]
	}
	return c == 0 && !allSame(d)
}

func validPAN(s string) bool {
	// 4th character is the holder type.
	return strings.ContainsRune("PCHFATBLJG", rune(s[3]))
}

func validTFN(s string) bool {
	d := stripSep(s)
	weights := []int{1, 4, 3, 7, 5, 8, 6, 9, 10}
	sum := 0
	for i := 0; i < len(d); i++ {
		sum += int(d[i]-'0') * weights[i]
	}
	return sum%11 == 0 && !allSame(d)
}

func validSIN(s string) bool {
	d := stripSep(s)
	return d[0] != '0' && luhnValid(d) && !allSame(d)
}

func validDETax(s string) bool {
	// Steueridentifikationsnummer: ISO 7064 MOD 11,10 check digit.
	d := stripSep(s)
	if d[0] == '0' {
		return false
	}
	product := 10
	for i := 0; i < 10; i++ {
		sum := (int(d[i]-'0') + product) % 10
		if sum == 0 {
			sum = 10
		}
		product = (2 * sum) % 11
	}
	check := 11 - product
	if check == 10 {
		check = 0
	}
	return int(d[10]-'0') == check
}

func validFRINSEE(s string) bool {
	d := stripSep(s)
	month := atoi(d[3:5])
	if month < 1 || month > 12 {
		return false
	}
	body := d[:13]
	// Corsica department 2A/2B counts as 19/18 for the key.
	body = strings.Replace(body, "2A", "19", 1)
	body = strings.Replace(body, "2B", "18", 1)
	n, err := strconv.ParseInt(body, 10, 64)
	if err != nil {
		return false
	}
	return atoi(d[13:15]) == int(97-n%97)
}

func validCPF(s string) bool {
	d := stripSep(s)
	if allSame(d) {
		return false
	}
	for _, upto := range []int{9, 10} {
		sum := 0
		for i := 0; i < upto; i++ {
			sum += int(d[i]-'0') * (upto + 1 - i)
		}
		if int(d[upto]-'0') != (sum*10)%11%10 {
			return false
		}
	}
	return true
}

func validCNPJ(s string) bool {
	d := stripSep(s)
	if allSame(d) {
		return false
	}
	for _, upto := range []int{12, 13} {
		sum, weight := 0, 2
		for i := upto - 1; i >= 0; i-- {
			sum += int(d[i]-'0') * weight
			weight++
			if weight > 9 {
				weight = 2
			}
		}
		check := 0
		if r := sum % 11; r >= 2 {
			check = 11 - r
		}
		if int(d[upto]-'0') != check {
			return false
		}
	}
	return true
}

var curpStates = map[string]bool{
	"AS": true, "BC": true, "BS": true, "CC": true, "CL": true, "CM": true,
	"CS": true, "CH": true, "DF": true, "DG": true, "GT": true, "GR": true,
	"HG": true, "JC": true, "MC": true, "MN": true, "MS": true, "NT": true,
	"NL": true, "OC": true, "PL": true, "QT": true, "QR": true, "SP": true,
	"SL": true, "SR": true, "TC": true, "TS": true, "TL": true, "VZ": true,
	"YN": true, "ZS": true, "NE": true,
}

func validCURP(s string) bool {
	if !validYMD(1900+atoi(s[4:6]), atoi(s[6:8]), atoi(s[8:10])) &&
		!validYMD(2000+atoi(s[4:6]), atoi(s[6:8]), atoi(s[8:10])) {
		return false
	}
	if !curpStates[s[11:13]] {
		return false
	}
	// Value table: digits, then A-Z with Ñ between N and O.
	// CURP text here is ASCII-only, so map letters directly.
	sum := 0
	for i := 0; i < 17; i++ {
		v := 0
		switch {
		case s[i] >= '0' && s[i] <= '9':
			v = int(s[i] - '0')
		case s[i] >= 'A' && s[i] <= 'N':
			v = int(s[i]-'A') + 10
		default: // O-Z shift by one for Ñ
			v = int(s[i]-'A') + 11
		}
		sum += v * (18 - i)
	}
	return int(s[17]-'0') == (10-sum%10)%10
}

func validMyNumber(s string) bool {
	d := stripSep(s)
	if d[0] == '0' || allSame(d) {
		return false
	}
	sum := 0
	for i := 0; i < 11; i++ {
		sum += int(d[10-i]-'0') * (i%6 + 2)
	}
	check := 0
	if r := sum % 11; r > 1 {
		check = 11 - r
	}
	return int(d[11]-'0') == check
}

func validKRRRN(s string) bool {
	d := stripSep(s)
	if !validYMD(1900+atoi(d[0:2]), atoi(d[2:4]), atoi(d[4:6])) &&
		!validYMD(2000+atoi(d[0:2]), atoi(d[2:4]), atoi(d[4:6])) {
		return false
	}
	weights := []int{2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5}
	sum := 0
	for i := 0; i < 12; i++ {
		sum += int(d[i]-'0') * weights[i]
	}
	return int(d[12]-'0') == (11-sum%11)%10
}

func validSGNRIC(s string) bool {
	// S/T (citizen/PR) and F/G (foreigner) series; the M series
	// check-letter table is not implemented, so M numbers are not
	// matched rather than matched on a guessed table.
	weights := []int{2, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i := 0; i < 7; i++ {
		sum += int(s[1+i]-'0') * weights[i]
	}
	if s[0] == 'T' || s[0] == 'G' {
		sum += 4
	}
	table := "JZIHGFEDCBA"
	if s[0] == 'F' || s[0] == 'G' {
		table = "XWUTRQPNMLK"
	}
	return table[sum%11] == s[8]
}

func validZAID(s string) bool {
	if !validYMD(1900+atoi(s[0:2]), atoi(s[2:4]), atoi(s[4:6])) &&
		!validYMD(2000+atoi(s[0:2]), atoi(s[2:4]), atoi(s[4:6])) {
		return false
	}
	// Digit 11 is citizenship (0 citizen, 1 permanent resident).
	return (s[10] == '0' || s[10] == '1') && luhnValid(s)
}

func validPESEL(s string) bool {
	month := atoi(s[2:4])
	century := 1900
	switch {
	case month >= 81 && month <= 92:
		century, month = 1800, month-80
	case month >= 61 && month <= 72:
		century, month = 2200, month-60
	case month >= 41 && month <= 52:
		century, month = 2100, month-40
	case month >= 21 && month <= 32:
		century, month = 2000, month-20
	case month >= 1 && month <= 12:
	default:
		return false
	}
	if !validYMD(century+atoi(s[0:2]), month, atoi(s[4:6])) {
		return false
	}
	weights := []int{1, 3, 7, 9, 1, 3, 7, 9, 1, 3}
	sum := 0
	for i := 0; i < 10; i++ {
		sum += int(s[i]-'0') * weights[i]
	}
	return int(s[10]-'0') == (10-sum%10)%10
}

func validITFiscal(s string) bool {
	// Month letter and day (01-31, or 41-71 for women) first.
	day := atoi(s[9:11])
	if !((day >= 1 && day <= 31) || (day >= 41 && day <= 71)) {
		return false
	}
	odd := map[byte]int{
		'0': 1, '1': 0, '2': 5, '3': 7, '4': 9, '5': 13, '6': 15, '7': 17,
		'8': 19, '9': 21, 'A': 1, 'B': 0, 'C': 5, 'D': 7, 'E': 9, 'F': 13,
		'G': 15, 'H': 17, 'I': 19, 'J': 21, 'K': 2, 'L': 4, 'M': 18,
		'N': 20, 'O': 11, 'P': 3, 'Q': 6, 'R': 8, 'S': 12, 'T': 14,
		'U': 16, 'V': 10, 'W': 22, 'X': 25, 'Y': 24, 'Z': 23,
	}
	sum := 0
	for i := 0; i < 15; i++ {
		if i%2 == 0 {
			sum += odd[s[i]]
		} else if s[i] >= '0' && s[i] <= '9' {
			sum += int(s[i] - '0')
		} else {
			sum += int(s[i] - 'A')
		}
	}
	return byte('A'+sum%26) == s[15]
}

func validNLBSN(s string) bool {
	if allSame(s) {
		return false
	}
	sum := 0
	for i := 0; i < 8; i++ {
		sum += int(s[i]-'0') * (9 - i)
	}
	sum -= int(s[8] - '0')
	return sum%11 == 0 && sum > 0
}

func validSEPerson(s string) bool {
	d := stripSep(strings.ReplaceAll(s, "+", ""))
	ten := d
	if len(d) == 12 {
		if !validYMD(atoi(d[0:4]), atoi(d[4:6]), atoi(d[6:8])%60) {
			return false
		}
		ten = d[2:]
	} else if !validYMD(1900+atoi(d[0:2]), atoi(d[2:4]), atoi(d[4:6])%60) &&
		!validYMD(2000+atoi(d[0:2]), atoi(d[2:4]), atoi(d[4:6])%60) {
		return false
	}
	// Coordination numbers add 60 to the birth day; %60 above maps
	// them back (day 60 itself is invalid either way via validYMD).
	return luhnValid(ten)
}

// --- vehicles, banks, coordinates, chains ---

func validVIN(s string) bool {
	// North-American check digit at position 9; VINs issued
	// without it are not matched rather than guessed at.
	trans := map[byte]int{}
	for i := 0; i <= 9; i++ {
		trans[byte('0'+i)] = i
	}
	for i, c := range "ABCDEFGHJKLMNPRSTUVWXYZ" {
		trans[byte(c)] = []int{1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 7, 9, 2, 3, 4, 5, 6, 7, 8, 9}[i]
	}
	weights := []int{8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i := 0; i < 17; i++ {
		sum += trans[s[i]] * weights[i]
	}
	check := byte('0' + sum%11)
	if sum%11 == 10 {
		check = 'X'
	}
	return s[8] == check && !allSame(s)
}

const isoCountries = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW"

func validSWIFT(s string) bool {
	// 4-letter bank, ISO country, 2-char location, optional branch.
	// Location second char '0' marks a test BIC; still an identifier.
	return strings.Contains(" "+isoCountries+" ", " "+s[4:6]+" ") && !allSame(s[:4])
}

func validGPS(s string) bool {
	parts := strings.Split(s, ",")
	if len(parts) != 2 {
		return false
	}
	lat, err1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
	lon, err2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
	return err1 == nil && err2 == nil && lat >= -90 && lat <= 90 &&
		lon >= -180 && lon <= 180 && !(lat == 0 && lon == 0)
}

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func validBTCBase58(s string) bool {
	// Base58Check: version byte + 20-byte hash + 4-byte checksum
	// (first 4 bytes of double SHA-256).
	var decoded []byte
	for i := 0; i < len(s); i++ {
		v := strings.IndexByte(base58Alphabet, s[i])
		if v < 0 {
			return false
		}
		carry := v
		for j := len(decoded) - 1; j >= 0; j-- {
			carry += 58 * int(decoded[j])
			decoded[j] = byte(carry % 256)
			carry /= 256
		}
		for carry > 0 {
			decoded = append([]byte{byte(carry % 256)}, decoded...)
			carry /= 256
		}
	}
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	decoded = append(make([]byte, zeros), decoded...)
	if len(decoded) != 25 || (decoded[0] != 0x00 && decoded[0] != 0x05) {
		return false
	}
	first := sha256.Sum256(decoded[:21])
	second := sha256.Sum256(first[:])
	return string(second[:4]) == string(decoded[21:])
}

func validBTCBech32(s string) bool {
	// BIP-173 bech32 (witness v0, 'q') / BIP-350 bech32m (v1+, 'p').
	const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	if len(s) < 14 || s[2] != '1' {
		return false
	}
	values := make([]int, 0, len(s))
	for _, c := range "bc" {
		values = append(values, int(c)>>5)
	}
	values = append(values, 0)
	for _, c := range "bc" {
		values = append(values, int(c)&31)
	}
	for i := 3; i < len(s); i++ {
		v := strings.IndexByte(charset, s[i])
		if v < 0 {
			return false
		}
		values = append(values, v)
	}
	polymod := 1
	gen := []int{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	for _, v := range values {
		top := polymod >> 25
		polymod = (polymod&0x1ffffff)<<5 ^ v
		for i, g := range gen {
			if (top>>i)&1 == 1 {
				polymod ^= g
			}
		}
	}
	switch s[3] {
	case 'q': // witness version 0
		return polymod == 1
	case 'p': // witness version 1 (taproot)
		return polymod == 0x2bc830a3
	default:
		return false
	}
}

func validETH(s string) bool {
	hexPart := s[2:]
	lower, upper := strings.ToLower(hexPart), strings.ToUpper(hexPart)
	if hexPart == lower || hexPart == upper {
		return !allSame(lower)
	}
	// Mixed case must satisfy the EIP-55 checksum casing.
	hash := keccak256([]byte(lower))
	for i := 0; i < 40; i++ {
		c := hexPart[i]
		if c >= '0' && c <= '9' {
			continue
		}
		nibble := hash[i/2] >> 4
		if i%2 == 1 {
			nibble = hash[i/2] & 0xf
		}
		if (nibble >= 8) != (c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// keccak256 is the original Keccak-256 (padding 0x01), as used by
// EIP-55 — not FIPS SHA3-256 (padding 0x06). Standard library only.
func keccak256(msg []byte) [32]byte {
	const rate = 136
	var state [25]uint64
	absorb := func(block []byte) {
		for i := 0; i < len(block)/8; i++ {
			var lane uint64
			for j := 0; j < 8; j++ {
				lane |= uint64(block[i*8+j]) << (8 * j)
			}
			state[i] ^= lane
		}
		keccakF1600(&state)
	}
	for len(msg) >= rate {
		absorb(msg[:rate])
		msg = msg[rate:]
	}
	block := make([]byte, rate)
	copy(block, msg)
	block[len(msg)] ^= 0x01
	block[rate-1] ^= 0x80
	absorb(block)
	var out [32]byte
	for i := 0; i < 4; i++ {
		for j := 0; j < 8; j++ {
			out[i*8+j] = byte(state[i] >> (8 * j))
		}
	}
	return out
}

func keccakF1600(a *[25]uint64) {
	rot := [25]int{0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14}
	pi := [25]int{0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4}
	rc := [24]uint64{
		0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
		0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
		0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
		0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
		0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
		0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
		0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
		0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
	}
	for round := 0; round < 24; round++ {
		var c, d [5]uint64
		for x := 0; x < 5; x++ {
			c[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20]
		}
		for x := 0; x < 5; x++ {
			d[x] = c[(x+4)%5] ^ bits.RotateLeft64(c[(x+1)%5], 1)
		}
		for i := 0; i < 25; i++ {
			a[i] ^= d[i%5]
		}
		var b [25]uint64
		for i := 0; i < 25; i++ {
			b[pi[i]] = bits.RotateLeft64(a[i], rot[i])
		}
		for y := 0; y < 5; y++ {
			for x := 0; x < 5; x++ {
				a[x+5*y] = b[x+5*y] ^ (^b[(x+1)%5+5*y] & b[(x+2)%5+5*y])
			}
		}
		a[0] ^= rc[round]
	}
}
