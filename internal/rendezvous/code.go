package rendezvous

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Pairing codes have the form <nameplate>-<xxx>-<xxx>, for example 42-k7m-p9q.
//
// The nameplate is a public routing number: it is the only part of the code a
// mailbox ever sees. The six-symbol password never leaves the client; it is
// used only as the CPace password. A mailbox operator therefore learns nothing
// that lets it test password guesses offline, and an active attacker gets one
// online guess per session (1 in 30^6, about 729 million).
const (
	// codeAlphabet omits 0, 1, i, l, o, and u so codes stay readable when a
	// terminal font does not distinguish similar glyphs.
	codeAlphabet          = "23456789abcdefghjkmnpqrstvwxyz"
	codeAlphabetSize      = len(codeAlphabet)
	codeRejectionLimit    = 256 - (256 % codeAlphabetSize)
	codePasswordSymbols   = 6
	codePasswordGroupSize = 3
	codeMaxRandomDraws    = codePasswordSymbols * 16

	// NameplateMax bounds the public routing number. It must stay above the
	// mailbox's active-session ceiling so a free nameplate always exists.
	NameplateMax              = 9999
	nameplateMaxDigits        = 4
	nameplateRejectionLimit   = (1 << 16) - ((1 << 16) % NameplateMax)
	nameplateMaxRandomDraws   = 16
	codeFormatExample         = "42-k7m-p9q"
	legacyCodeFormatPattern   = `^[2-9a-hj-km-np-tv-z]{3}-[2-9a-hj-km-np-tv-z]{3}$`
	codeSymbolPatternFragment = `[2-9a-hj-km-np-tv-z]`
)

var (
	errCodeEmpty     = errors.New("pairing code is empty")
	legacyCodeFormat = regexp.MustCompile(`(?i)` + legacyCodeFormatPattern)
)

// CodeTextPattern matches a whole Wormzy pairing code embedded in free text so
// diagnostics can redact it. Word boundaries keep it from matching fragments
// of longer tokens.
var CodeTextPattern = regexp.MustCompile(fmt.Sprintf(`(?i)\b[1-9][0-9]{0,%d}-%s{%d}-%s{%d}\b`,
	nameplateMaxDigits-1,
	codeSymbolPatternFragment, codePasswordGroupSize,
	codeSymbolPatternFragment, codePasswordSymbols-codePasswordGroupSize))

// PairingCode is a parsed, canonical pairing code.
type PairingCode struct {
	// Nameplate is the public decimal routing number, without leading zeros.
	Nameplate string
	// Password is the secret part in canonical "xxx-xxx" form.
	Password string
}

// String returns the canonical code shown to users and fed to the PAKE.
func (c PairingCode) String() string {
	return c.Nameplate + "-" + c.Password
}

// GenerateCode returns a cryptographically random canonical pairing code.
func GenerateCode() (string, error) {
	code, err := generateCodeFrom(rand.Reader)
	if err != nil {
		return "", err
	}
	return code.String(), nil
}

// NormalizeCode validates a pairing code and returns its canonical form.
func NormalizeCode(code string) (string, error) {
	parsed, err := ParseCode(code)
	if err != nil {
		return "", err
	}
	return parsed.String(), nil
}

// CodeNameplate returns the public routing nameplate of a valid code.
func CodeNameplate(code string) (string, error) {
	parsed, err := ParseCode(code)
	if err != nil {
		return "", err
	}
	return parsed.Nameplate, nil
}

// ParseCode validates a typed pairing code. It is lenient about what people
// actually type: surrounding space, letter case, and spaces in place of
// hyphens are accepted, as is a password typed without its middle hyphen.
// The nameplate must be separated from the password because the password
// alphabet also contains digits.
func ParseCode(input string) (PairingCode, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return PairingCode{}, errCodeEmpty
	}
	if legacyCodeFormat.MatchString(trimmed) {
		return PairingCode{}, legacyCodeError()
	}
	nameplateText, passwordText, found := strings.Cut(strings.ReplaceAll(trimmed, " ", "-"), "-")
	if !found {
		return PairingCode{}, invalidCodeFormatError()
	}
	nameplate, err := parseNameplate(nameplateText)
	if err != nil {
		return PairingCode{}, err
	}
	password, err := parsePassword(passwordText)
	if err != nil {
		return PairingCode{}, err
	}
	return PairingCode{Nameplate: nameplate, Password: password}, nil
}

// parseNameplate accepts 1..NameplateMax written in decimal without leading
// zeros, so every nameplate has exactly one spelling.
func parseNameplate(text string) (string, error) {
	if text == "" || len(text) > nameplateMaxDigits || text[0] == '0' {
		return "", invalidCodeFormatError()
	}
	for _, r := range text {
		if r < '0' || r > '9' {
			return "", invalidCodeFormatError()
		}
	}
	value, err := strconv.Atoi(text)
	if err != nil || value < 1 || value > NameplateMax {
		return "", invalidCodeFormatError()
	}
	return text, nil
}

// parsePassword canonicalizes the six secret symbols into "xxx-xxx" form.
// Hyphens between symbols are optional; any other character is rejected.
func parsePassword(text string) (string, error) {
	symbols := make([]byte, 0, codePasswordSymbols)
	for _, r := range text {
		if r == '-' {
			continue
		}
		if r > 0x7f {
			return "", fmt.Errorf("pairing code contains non-ASCII character %q", r)
		}
		lower := byte(r) // #nosec G115 -- r is ASCII, checked above.
		if lower >= 'A' && lower <= 'Z' {
			lower += 'a' - 'A'
		}
		if strings.IndexByte(codeAlphabet, lower) < 0 {
			return "", fmt.Errorf("pairing code contains invalid character %q", r)
		}
		symbols = append(symbols, lower)
	}
	if len(symbols) != codePasswordSymbols {
		return "", invalidCodeFormatError()
	}
	return string(symbols[:codePasswordGroupSize]) + "-" + string(symbols[codePasswordGroupSize:]), nil
}

// invalidCodeFormatError explains the expected shape with a concrete example.
func invalidCodeFormatError() error {
	return fmt.Errorf("pairing code must look like %s (a number, then six letters or digits)", codeFormatExample)
}

// legacyCodeError recognizes codes from pre-v3 clients and explains the fix.
func legacyCodeError() error {
	return fmt.Errorf("this code uses the old xxx-xxx format; both people need the current Wormzy (codes now look like %s)", codeFormatExample)
}

// generateCodeFrom draws a uniform nameplate and password from random.
func generateCodeFrom(random io.Reader) (PairingCode, error) {
	nameplate, err := generateNameplateFrom(random)
	if err != nil {
		return PairingCode{}, err
	}
	password, err := generatePasswordFrom(random)
	if err != nil {
		return PairingCode{}, err
	}
	return PairingCode{Nameplate: nameplate, Password: password}, nil
}

// generateNameplateFrom draws 1..NameplateMax uniformly with bounded
// rejection sampling so a broken random source cannot spin forever.
func generateNameplateFrom(random io.Reader) (string, error) {
	var draw [2]byte
	for attempt := 0; attempt < nameplateMaxRandomDraws; attempt++ {
		if _, err := io.ReadFull(random, draw[:]); err != nil {
			return "", fmt.Errorf("read nameplate randomness: %w", err)
		}
		value := int(binary.BigEndian.Uint16(draw[:]))
		if value >= nameplateRejectionLimit {
			continue
		}
		return strconv.Itoa(value%NameplateMax + 1), nil
	}
	return "", errors.New("nameplate random source did not yield usable values")
}

// generatePasswordFrom draws six uniform base-30 symbols with bounded
// rejection sampling, avoiding modulo bias.
func generatePasswordFrom(random io.Reader) (string, error) {
	encoded := make([]byte, 0, codePasswordSymbols)
	var draw [1]byte
	for attempt := 0; len(encoded) < codePasswordSymbols && attempt < codeMaxRandomDraws; attempt++ {
		if _, err := io.ReadFull(random, draw[:]); err != nil {
			return "", fmt.Errorf("read pairing-code randomness: %w", err)
		}
		value := int(draw[0])
		if value >= codeRejectionLimit {
			continue
		}
		encoded = append(encoded, codeAlphabet[value%codeAlphabetSize])
	}
	if len(encoded) != codePasswordSymbols {
		return "", errors.New("pairing-code random source did not yield usable values")
	}
	return parsePassword(string(encoded))
}
