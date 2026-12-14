package transport

import (
	"strings"
	"testing"
)

const testPairingCode = "42-mfr-ggz"

// TestDeriveMailboxSessionID_UsesOnlyNameplate verifies routing is stable,
// domain-separated, and independent of the secret password: two codes that
// share a nameplate route to the same session, so the identifier carries no
// information an operator could use to test password guesses.
func TestDeriveMailboxSessionID_UsesOnlyNameplate(t *testing.T) {
	first, err := deriveMailboxSessionID(testPairingCode)
	if err != nil {
		t.Fatalf("derive mailbox session ID: %v", err)
	}
	if !validMailboxSessionID(first) {
		t.Fatalf("derived ID %q is invalid", first)
	}
	tests := []struct {
		name     string
		code     string
		wantSame bool
	}{
		{"normalized spelling", strings.ToUpper(testPairingCode), true},
		{"different password", "42-zzz-zzz", true},
		{"different nameplate", "43-mfr-ggz", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := deriveMailboxSessionID(tt.code)
			if err != nil {
				t.Fatalf("derive mailbox session ID: %v", err)
			}
			if (got == first) != tt.wantSame {
				t.Fatalf("deriveMailboxSessionID(%q) == base is %v; want %v", tt.code, got == first, tt.wantSame)
			}
		})
	}
}

// TestValidMailboxSessionIDRejectsNoncanonicalEncoding verifies alternate base64 spellings cannot select a key.
func TestValidMailboxSessionIDRejectsNoncanonicalEncoding(t *testing.T) {
	canonical := mailboxSessionIDPrefix + strings.Repeat("A", 43)
	if !validMailboxSessionID(canonical) {
		t.Fatalf("canonical zero identifier %q was rejected", canonical)
	}
	noncanonical := canonical[:len(canonical)-1] + "B"
	if validMailboxSessionID(noncanonical) {
		t.Fatalf("noncanonical identifier %q was accepted", noncanonical)
	}
}

// TestNormalizeConfiguredPairingCodeRequiresCurrentFormat verifies legacy
// codes are rejected before any value reaches the mailbox.
func TestNormalizeConfiguredPairingCodeRequiresCurrentFormat(t *testing.T) {
	if _, err := normalizeConfiguredPairingCode("recv", "mfr-ggz"); err == nil {
		t.Fatal("accepted legacy low-entropy pairing code")
	}
	if _, err := normalizeConfiguredPairingCode("recv", ""); err == nil {
		t.Fatal("accepted empty receiver pairing code")
	}
	if got, err := normalizeConfiguredPairingCode("recv", strings.ToUpper(testPairingCode)); err != nil || got != testPairingCode {
		t.Fatalf("normalized code = %q, %v; want %q", got, err, testPairingCode)
	}
	generated, err := normalizeConfiguredPairingCode("send", "")
	if err != nil {
		t.Fatalf("generate sender code: %v", err)
	}
	if _, err := deriveMailboxSessionID(generated); err != nil {
		t.Fatalf("generated code is unusable: %v", err)
	}
}
