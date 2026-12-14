package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
)

// handshakeResult is one side's outcome of runHybridHandshake.
type handshakeResult struct {
	secret []byte
	err    error
}

// runHandshakePair runs both handshake roles over an in-memory pipe. tamper,
// when set, sits between the peers and may rewrite responder-bound bytes.
func runHandshakePair(t *testing.T, initiatorPSK, responderPSK []byte, tamper func(io.Reader, io.Writer)) (handshakeResult, handshakeResult) {
	t.Helper()
	initiatorConn, middleIn := net.Pipe()
	middleOut, responderConn := net.Pipe()
	deadline := time.Now().Add(10 * time.Second)
	for _, conn := range []net.Conn{initiatorConn, middleIn, middleOut, responderConn} {
		_ = conn.SetDeadline(deadline)
		defer conn.Close()
	}
	if tamper == nil {
		tamper = func(r io.Reader, w io.Writer) { _, _ = io.Copy(w, r) }
	}
	go tamper(middleIn, middleOut)
	go func() { _, _ = io.Copy(middleIn, middleOut) }()

	responderDone := make(chan handshakeResult, 1)
	go func() {
		secret, err := runHybridHandshake(responderConn, false, responderPSK)
		if err != nil {
			_ = responderConn.Close()
		}
		responderDone <- handshakeResult{secret, err}
	}()
	secret, err := runHybridHandshake(initiatorConn, true, initiatorPSK)
	if err != nil {
		_ = initiatorConn.Close()
	}
	return handshakeResult{secret, err}, <-responderDone
}

// TestHybridHandshake_AgreesOnFreshSecret verifies both roles derive the same
// 32-byte secret, that it differs from the PAKE key, and that every session
// yields a new one.
func TestHybridHandshake_AgreesOnFreshSecret(t *testing.T) {
	psk := bytes.Repeat([]byte{7}, sessionSecretSize)
	first, firstResponder := runHandshakePair(t, psk, psk, nil)
	if first.err != nil || firstResponder.err != nil {
		t.Fatalf("handshake errors: initiator=%v responder=%v", first.err, firstResponder.err)
	}
	if len(first.secret) != sessionSecretSize || !bytes.Equal(first.secret, firstResponder.secret) {
		t.Fatal("peers derived different session secrets")
	}
	if bytes.Equal(first.secret, psk) {
		t.Fatal("session secret equals the PAKE key")
	}
	second, _ := runHandshakePair(t, psk, psk, nil)
	if second.err != nil || bytes.Equal(first.secret, second.secret) {
		t.Fatalf("second session reused key material (err=%v)", second.err)
	}
}

// TestHybridHandshake_RejectsWrongKeyOrTampering verifies a peer without the
// PAKE key, or a man in the middle flipping a bit, cannot complete the
// handshake.
func TestHybridHandshake_RejectsWrongKeyOrTampering(t *testing.T) {
	psk := bytes.Repeat([]byte{7}, sessionSecretSize)
	flipLastByteOfFirstMessage := func(r io.Reader, w io.Writer) {
		message, err := readHandshakeFrame(r)
		if err != nil {
			return
		}
		message[len(message)-1] ^= 1
		if writeHandshakeFrame(w, message) == nil {
			_, _ = io.Copy(w, r)
		}
	}
	tests := []struct {
		name         string
		responderPSK []byte
		tamper       func(io.Reader, io.Writer)
	}{
		{name: "wrong PAKE key", responderPSK: bytes.Repeat([]byte{8}, sessionSecretSize)},
		{name: "tampered message", responderPSK: psk, tamper: flipLastByteOfFirstMessage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, responder := runHandshakePair(t, psk, tt.responderPSK, tt.tamper)
			if !errors.Is(responder.err, errPeerKeyConfirmation) {
				t.Fatalf("responder error = %v; want %v", responder.err, errPeerKeyConfirmation)
			}
		})
	}
}

// TestHybridHandshake_RejectsShortPSK verifies the handshake never runs with
// a malformed PAKE key.
func TestHybridHandshake_RejectsShortPSK(t *testing.T) {
	if _, err := runHybridHandshake(&bytes.Buffer{}, true, []byte("short")); err == nil {
		t.Fatal("runHybridHandshake accepted a short PSK")
	}
}

// TestKeySchedule_SubkeysAreSeparated verifies each label yields a distinct
// key, none equal to the session secret, and malformed secrets are refused.
func TestKeySchedule_SubkeysAreSeparated(t *testing.T) {
	secret := bytes.Repeat([]byte{3}, sessionSecretSize)
	seen := map[string]string{string(secret): "session secret"}
	for _, label := range []string{fileAEADKeyLabel, sasLabel, transferCompletionKeyLabel, transferRecoveryMACLabel, transferRecoveryKeyLabel} {
		key, err := deriveSubkey(secret, label)
		if err != nil {
			t.Fatalf("deriveSubkey(%s): %v", label, err)
		}
		if other, dup := seen[string(key)]; dup {
			t.Fatalf("%s key equals %s", label, other)
		}
		seen[string(key)] = label
	}
	if _, err := deriveSubkey(secret[:16], fileAEADKeyLabel); !errors.Is(err, errInvalidSessionSecret) {
		t.Fatalf("short secret error = %v; want %v", err, errInvalidSessionSecret)
	}
}

// TestKeySchedule_SASFormat verifies the SAS is stable for a secret, two
// groups of four digits, and changes with the secret.
func TestKeySchedule_SASFormat(t *testing.T) {
	first, err := deriveSAS(bytes.Repeat([]byte{1}, sessionSecretSize))
	if err != nil {
		t.Fatalf("deriveSAS: %v", err)
	}
	again, _ := deriveSAS(bytes.Repeat([]byte{1}, sessionSecretSize))
	other, _ := deriveSAS(bytes.Repeat([]byte{2}, sessionSecretSize))
	if first != again || first == other {
		t.Fatalf("SAS not deterministic per secret: %q %q %q", first, again, other)
	}
	if len(first) != 9 || first[4] != '-' || strings.Trim(first, "0123456789-") != "" {
		t.Fatalf("SAS %q is not ####-####", first)
	}
}

// TestWrongCodeTransferFailsClearly verifies that a receiver who has the
// right nameplate but the wrong password never receives the file, and both
// people are told the codes do not match.
func TestWrongCodeTransferFailsClearly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mini, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	defer mini.Close()
	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "secret.txt")
	if err := os.WriteFile(srcPath, []byte("top secret"), 0o600); err != nil {
		t.Fatalf("write src: %v", err)
	}
	recvDir := t.TempDir()

	sendErr, recvErr := runLoopbackPair(ctx, t, mini.Addr(), srcPath, "42-mfr-ggz", "42-mfr-ggy", recvDir)
	for role, err := range map[string]error{"sender": sendErr, "receiver": recvErr} {
		if err == nil || !strings.Contains(err.Error(), "codes don't match") {
			t.Errorf("%s error = %v; want a code-mismatch message", role, err)
		}
	}
	if entries, _ := os.ReadDir(recvDir); len(entries) != 0 {
		t.Fatalf("receiver wrote %d entries despite the wrong code", len(entries))
	}
}
