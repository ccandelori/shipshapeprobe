// Pure token-analysis helpers: Shannon entropy, character-class
// detection, sequential-digits sniff, JWT decode. These are exported
// so unit tests can exercise them without standing up an HTTP server.
package auth

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"regexp"
	"strings"
)

// ShannonEntropy returns the per-character Shannon entropy of s in
// bits/char. Empty input returns 0.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := map[rune]int{}
	for _, r := range s {
		freq[r]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range freq {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// TokenEntropyBits returns total entropy = bits/char * length.
func TokenEntropyBits(s string) float64 {
	return ShannonEntropy(s) * float64(len(s))
}

// CharClass enumerates the character buckets we detect in a token.
type CharClass string

const (
	ClassLower CharClass = "lower"
	ClassUpper CharClass = "upper"
	ClassDigit CharClass = "digit"
	ClassOther CharClass = "other"
)

var (
	reLower = regexp.MustCompile(`[a-z]`)
	reUpper = regexp.MustCompile(`[A-Z]`)
	reDigit = regexp.MustCompile(`[0-9]`)
	reOther = regexp.MustCompile(`[^a-zA-Z0-9]`)
)

// CharClasses returns the distinct character classes present in s.
// Order: lower, upper, digit, other (when present).
func CharClasses(s string) []CharClass {
	var out []CharClass
	if reLower.MatchString(s) {
		out = append(out, ClassLower)
	}
	if reUpper.MatchString(s) {
		out = append(out, ClassUpper)
	}
	if reDigit.MatchString(s) {
		out = append(out, ClassDigit)
	}
	if reOther.MatchString(s) {
		out = append(out, ClassOther)
	}
	return out
}

var reAllDigits = regexp.MustCompile(`^\d+$`)

// SequentialDigits reports whether s is purely digits and either
// strictly increasing or strictly decreasing by 1 (e.g., "1234" or
// "98765"). Requires length >= 4 to avoid trivial 3-digit hits.
func SequentialDigits(s string) bool {
	if len(s) < 4 || !reAllDigits.MatchString(s) {
		return false
	}
	diffs := make([]int, 0, len(s)-1)
	for i := 1; i < len(s); i++ {
		diffs = append(diffs, int(s[i])-int(s[i-1]))
	}
	allOne := true
	allMinusOne := true
	for _, d := range diffs {
		if d != 1 {
			allOne = false
		}
		if d != -1 {
			allMinusOne = false
		}
	}
	return allOne || allMinusOne
}

var reJWTChars = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// LooksJWT is a cheap structural sniff for "this could be a JWT".
// Exactly two dots plus the URL-safe base64 alphabet.
func LooksJWT(s string) bool {
	if !reJWTChars.MatchString(s) {
		return false
	}
	return strings.Count(s, ".") == 2
}

// base64URLDecode is permissive about padding (JWT segments are
// usually unpadded).
func base64URLDecode(s string) ([]byte, error) {
	switch len(s) % 4 {
	case 2:
		s += "=="
	case 3:
		s += "="
	}
	return base64.URLEncoding.DecodeString(s)
}

// JWT is the decoded shape returned by DecodeJWT. Header and Payload
// are kept as generic maps so callers can dip into arbitrary claims
// without us pre-modelling every possible JWT.
type JWT struct {
	Header  map[string]any
	Payload map[string]any
}

// DecodeJWT decodes the header + payload segments of a JWT. Returns
// nil when token doesn't look like a JWT or when both segments fail
// to parse. Either segment may individually be nil.
func DecodeJWT(token string) *JWT {
	if !LooksJWT(token) {
		return nil
	}
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil
	}
	hdr := decodeJSONSegment(parts[0])
	pld := decodeJSONSegment(parts[1])
	if hdr == nil && pld == nil {
		return nil
	}
	return &JWT{Header: hdr, Payload: pld}
}

func decodeJSONSegment(s string) map[string]any {
	raw, err := base64URLDecode(s)
	if err != nil {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

var reLooksBase64Printable = regexp.MustCompile(`^[A-Za-z0-9+/=_-]+$`)
var rePrintableASCII = regexp.MustCompile(`^[\x20-\x7E]+$`)
var reHasLetter = regexp.MustCompile(`[a-zA-Z]`)

// LooksBase64Plaintext returns true when s is base64-shaped AND
// decoding it yields readable ASCII with at least one letter — the
// hallmark of a "encoded credential string" stored as base64 of
// "user:pass" or similar.
func LooksBase64Plaintext(s string) bool {
	if !reLooksBase64Printable.MatchString(s) {
		return false
	}
	raw, err := base64URLDecode(s)
	if err != nil {
		return false
	}
	t := string(raw)
	return rePrintableASCII.MatchString(t) && reHasLetter.MatchString(t)
}

// TokenAnalysis is the pure analysis result for a token. The probe's
// finding builders read fields off this rather than running the
// regexes themselves.
type TokenAnalysis struct {
	EntropyBits           float64
	Length                int
	Classes               []CharClass
	JWT                   *JWT
	JWTAlgNone            bool
	SequentialDigits      bool
	LooksBase64Plaintext  bool
}

// AnalyzeToken runs every pure check against token in one pass.
func AnalyzeToken(token string) TokenAnalysis {
	jwt := DecodeJWT(token)
	algNone := false
	if jwt != nil && jwt.Header != nil {
		if alg, ok := jwt.Header["alg"].(string); ok {
			algNone = strings.EqualFold(alg, "none")
		}
	}
	return TokenAnalysis{
		EntropyBits:          TokenEntropyBits(token),
		Length:               len(token),
		Classes:              CharClasses(token),
		JWT:                  jwt,
		JWTAlgNone:           algNone,
		SequentialDigits:     SequentialDigits(token),
		LooksBase64Plaintext: LooksBase64Plaintext(token),
	}
}
