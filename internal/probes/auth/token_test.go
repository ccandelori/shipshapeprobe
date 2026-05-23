package auth

import (
	"math"
	"slices"
	"testing"
)

func TestShannonEntropyEmpty(t *testing.T) {
	if got := ShannonEntropy(""); got != 0 {
		t.Errorf("entropy of empty = %v; want 0", got)
	}
}

func TestShannonEntropyUniformAlphabet(t *testing.T) {
	// "ab" — each char 50% — H = -2 * 0.5 * log2(0.5) = 1 bit/char
	got := ShannonEntropy("ab")
	if math.Abs(got-1.0) > 1e-9 {
		t.Errorf("ShannonEntropy(ab) = %v; want 1.0", got)
	}
}

func TestTokenEntropyBitsScales(t *testing.T) {
	// 32-char hex string ≈ 4 bits/char (16 unique chars). 32 * 4 = 128 bits.
	hex := "0123456789abcdef0123456789abcdef"
	got := TokenEntropyBits(hex)
	if math.Abs(got-128.0) > 1.0 {
		t.Errorf("TokenEntropyBits(hex32) = %v; want ~128", got)
	}
}

func TestCharClasses(t *testing.T) {
	cs := CharClasses("Abc123!")
	if !slices.Contains(cs, ClassLower) ||
		!slices.Contains(cs, ClassUpper) ||
		!slices.Contains(cs, ClassDigit) ||
		!slices.Contains(cs, ClassOther) {
		t.Errorf("expected all four classes; got %v", cs)
	}
	cs = CharClasses("aaaa")
	if !slices.Equal(cs, []CharClass{ClassLower}) {
		t.Errorf("only lowercase expected; got %v", cs)
	}
}

func TestSequentialDigits(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"1234", true},
		{"98765", true},
		{"12346", false},
		{"123", false},  // too short
		{"abcd", false}, // non-digit
		{"1111", false}, // not strictly monotonic
	}
	for _, c := range cases {
		if got := SequentialDigits(c.in); got != c.want {
			t.Errorf("SequentialDigits(%q) = %v; want %v", c.in, got, c.want)
		}
	}
}

func TestLooksJWT(t *testing.T) {
	if !LooksJWT("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.") {
		t.Error("classic 3-segment JWT should match")
	}
	if LooksJWT("not-a-jwt") {
		t.Error("plain string should not match")
	}
	if LooksJWT("aaa.bbb.ccc.ddd") {
		t.Error("too many segments should not match")
	}
}

func TestDecodeJWTAlgNone(t *testing.T) {
	// {"alg":"none","typ":"JWT"} base64url-encoded.
	tok := "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0."
	j := DecodeJWT(tok)
	if j == nil {
		t.Fatal("expected JWT; got nil")
	}
	if alg, _ := j.Header["alg"].(string); alg != "none" {
		t.Errorf("alg = %q; want none", alg)
	}
}

func TestDecodeJWTBadInputReturnsNil(t *testing.T) {
	if DecodeJWT("garbage") != nil {
		t.Error("garbage should decode to nil")
	}
}

func TestAnalyzeTokenJWTAlgNoneSet(t *testing.T) {
	tok := "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."
	a := AnalyzeToken(tok)
	if !a.JWTAlgNone {
		t.Error("JWTAlgNone should be true for alg:none JWT")
	}
	if a.JWT == nil {
		t.Error("AnalyzeToken should expose decoded JWT")
	}
}

func TestAnalyzeTokenSequentialFlag(t *testing.T) {
	a := AnalyzeToken("123456")
	if !a.SequentialDigits {
		t.Error("SequentialDigits flag should be set")
	}
}
