package rendezvous

import (
	"errors"
	"regexp"
	"strings"
	"testing"
)

var canonicalCodePattern = regexp.MustCompile(`^[1-9][0-9]{0,3}-[2-9a-hj-km-np-tv-z]{3}-[2-9a-hj-km-np-tv-z]{3}$`)

// TestCode_GeneratedFormat verifies generated codes are canonical, use a
// nameplate in range, and round-trip through ParseCode unchanged.
func TestCode_GeneratedFormat(t *testing.T) {
	for i := 0; i < 200; i++ {
		code, err := GenerateCode()
		if err != nil {
			t.Fatalf("GenerateCode: %v", err)
		}
		if !canonicalCodePattern.MatchString(code) {
			t.Fatalf("code %q is not canonical", code)
		}
		parsed, err := ParseCode(code)
		if err != nil || parsed.String() != code {
			t.Fatalf("ParseCode(%q) = %q, %v", code, parsed, err)
		}
	}
}

// TestCode_GenerateFromUsesRejectionSampling pins deterministic output and
// shows out-of-range draws are discarded instead of folded with modulo.
func TestCode_GenerateFromUsesRejectionSampling(t *testing.T) {
	random := []byte{
		0xff, 0xff, // 65535 >= rejection limit: discarded
		0x00, 0x29, // 41 -> nameplate 42
		240, 255, 0, 1, 16, 17, 18, 29, // 240 and 255 discarded
	}
	code, err := generateCodeFrom(strings.NewReader(string(random)))
	if err != nil {
		t.Fatalf("generateCodeFrom: %v", err)
	}
	if got, want := code.String(), "42-23j-kmz"; got != want {
		t.Fatalf("generated code = %q; want %q", got, want)
	}
}

// TestCode_AlphabetIsUnambiguous verifies the password alphabet is 30 unique
// lowercase ASCII symbols without commonly confused glyphs.
func TestCode_AlphabetIsUnambiguous(t *testing.T) {
	if codeAlphabetSize != 30 {
		t.Fatalf("alphabet size = %d; want 30", codeAlphabetSize)
	}
	seen := make(map[byte]bool, codeAlphabetSize)
	for index := range codeAlphabetSize {
		symbol := codeAlphabet[index]
		isDigit := symbol >= '2' && symbol <= '9'
		isLowercase := symbol >= 'a' && symbol <= 'z'
		if !isDigit && !isLowercase {
			t.Fatalf("alphabet contains noncanonical symbol %q", symbol)
		}
		if strings.ContainsRune("01ilou", rune(symbol)) {
			t.Fatalf("alphabet contains ambiguous symbol %q", symbol)
		}
		if seen[symbol] {
			t.Fatalf("alphabet contains duplicate symbol %q", symbol)
		}
		seen[symbol] = true
	}
}

type failingCodeReader struct{}

// Read always fails so code generation's fail-closed path can be tested.
func (failingCodeReader) Read([]byte) (int, error) {
	return 0, errors.New("random source unavailable")
}

type rejectedCodeReader struct{}

// Read returns only values outside every sampling range so bounded rejection
// can be tested.
func (rejectedCodeReader) Read(p []byte) (int, error) {
	for index := range p {
		p[index] = 0xff
	}
	return len(p), nil
}

// TestCode_GenerateFailsClosed verifies a broken random source yields an
// error, never a predictable code, and never spins forever.
func TestCode_GenerateFailsClosed(t *testing.T) {
	for name, random := range map[string]interface{ Read([]byte) (int, error) }{
		"read error":      failingCodeReader{},
		"always rejected": rejectedCodeReader{},
	} {
		t.Run(name, func(t *testing.T) {
			if code, err := generateCodeFrom(random); err == nil {
				t.Fatalf("generateCodeFrom = %q; want error", code)
			}
		})
	}
}

// TestCode_ParseAcceptsWhatPeopleType verifies case, spacing, and a missing
// middle hyphen do not stop two people from pairing.
func TestCode_ParseAcceptsWhatPeopleType(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"42-k7m-p9q", "42-k7m-p9q"},
		{"42-K7M-P9Q", "42-k7m-p9q"},
		{"  42-k7m-p9q\n", "42-k7m-p9q"},
		{"42 k7m p9q", "42-k7m-p9q"},
		{"42-k7mp9q", "42-k7m-p9q"},
		{"1-222-222", "1-222-222"},
		{"9999-zzz-zzz", "9999-zzz-zzz"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := NormalizeCode(tt.input)
			if err != nil || got != tt.want {
				t.Fatalf("NormalizeCode(%q) = %q, %v; want %q", tt.input, got, err, tt.want)
			}
		})
	}
}

// TestCode_ParseRejectsMalformedInput verifies malformed codes fail before
// any value reaches the mailbox.
func TestCode_ParseRejectsMalformedInput(t *testing.T) {
	for _, invalid := range []string{
		"",
		"42",
		"42-",
		"k7m-p9q-42",
		"0-k7m-p9q",
		"042-k7m-p9q",
		"10000-k7m-p9q",
		"-1-k7m-p9q",
		"42k7mp9q",
		"42-k7m-p9",
		"42-k7m-p9qq",
		"42-k7i-p9q",
		"42-k7l-p9q",
		"42-k7o-p9q",
		"42-k70-p9q",
		"42-k71-p9q",
		"42-k7u-p9q",
		"42-k7_-p9q",
		"42-K7m-p9q", // Kelvin sign, not ASCII K
		"４２-k7m-p9q", // full-width digits
	} {
		t.Run(invalid, func(t *testing.T) {
			if got, err := NormalizeCode(invalid); err == nil {
				t.Fatalf("NormalizeCode(%q) = %q; want error", invalid, got)
			}
		})
	}
}

// TestCode_ParseExplainsLegacyFormat gives people with an old client an
// actionable upgrade message instead of a bare syntax error.
func TestCode_ParseExplainsLegacyFormat(t *testing.T) {
	_, err := NormalizeCode("23j-kmz")
	if err == nil {
		t.Fatal("NormalizeCode accepted a pre-v3 code")
	}
	for _, expected := range []string{"old xxx-xxx format", codeFormatExample} {
		if !strings.Contains(err.Error(), expected) {
			t.Fatalf("error %q does not contain %q", err, expected)
		}
	}
}

// TestCode_NameplateIsOnlyPublicPart verifies CodeNameplate never returns
// password material.
func TestCode_NameplateIsOnlyPublicPart(t *testing.T) {
	nameplate, err := CodeNameplate("42-k7m-p9q")
	if err != nil || nameplate != "42" {
		t.Fatalf("CodeNameplate = %q, %v; want 42", nameplate, err)
	}
}

// TestCode_TextPatternMatchesOnlyWholeCodes verifies redaction matches whole
// codes without tearing code-shaped pieces out of ordinary words.
func TestCode_TextPatternMatchesOnlyWholeCodes(t *testing.T) {
	for _, code := range []string{"42-k7m-p9q", "42-K7M-P9Q", "9999-zzz-zzz"} {
		if !CodeTextPattern.MatchString("code=" + code) {
			t.Errorf("CodeTextPattern did not match %q", code)
		}
	}
	for _, ordinary := range []string{"direct-race", "send-ns", "x42-k7m-p9qx", "42-k7mp9q", "23j-kmz", "2026-12-14"} {
		if CodeTextPattern.MatchString(ordinary) {
			t.Errorf("CodeTextPattern matched ordinary text %q", ordinary)
		}
	}
}
