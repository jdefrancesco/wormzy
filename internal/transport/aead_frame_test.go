package transport

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// newTestFrameCipher returns an XChaCha20-Poly1305 cipher under a zero key.
func newTestFrameCipher(t *testing.T) cipherAEAD {
	t.Helper()
	aead, err := chacha20poly1305.NewX(make([]byte, chacha20poly1305.KeySize))
	if err != nil {
		t.Fatalf("create AEAD: %v", err)
	}
	return aead
}

// TestAEADReaderRejectsOversizedFrameBeforeAllocation verifies relay-visible
// framing cannot request an attacker-controlled allocation.
func TestAEADReaderRejectsOversizedFrameBeforeAllocation(t *testing.T) {
	var wire bytes.Buffer
	if err := binary.Write(&wire, binary.BigEndian, uint32(maxAEADCiphertextSize+1)); err != nil {
		t.Fatalf("write hostile length: %v", err)
	}
	reader := &aeadReader{r: &wire, aead: newTestFrameCipher(t)}
	if _, err := reader.ReadChunk(frameKindData); err == nil || !strings.Contains(err.Error(), "invalid encrypted frame size") {
		t.Fatalf("ReadChunk error = %v; want bounded-frame rejection", err)
	}
}

// TestAEADWriterRejectsOversizedPlaintext verifies locally generated frames
// cannot overflow or violate the encrypted framing contract.
func TestAEADWriterRejectsOversizedPlaintext(t *testing.T) {
	writer := &aeadWriter{w: &bytes.Buffer{}, aead: newTestFrameCipher(t)}
	if err := writer.WriteChunk(frameKindData, make([]byte, maxAEADPlaintextSize+1)); err == nil {
		t.Fatal("WriteChunk accepted oversized plaintext")
	}
}

// TestAEADFrame_RoleAndOrderAreAuthenticated verifies a frame only opens in
// the role it was sealed for and at its position in the stream.
func TestAEADFrame_RoleAndOrderAreAuthenticated(t *testing.T) {
	aead := newTestFrameCipher(t)
	var wire bytes.Buffer
	writer := &aeadWriter{w: &wire, aead: aead}
	for _, frame := range []struct {
		kind    frameKind
		payload string
	}{{frameKindHeader, "header"}, {frameKindData, "data"}, {frameKindTrailer, "trailer"}} {
		if err := writer.WriteChunk(frame.kind, []byte(frame.payload)); err != nil {
			t.Fatalf("WriteChunk(%d): %v", frame.kind, err)
		}
	}
	stream := wire.Bytes()

	t.Run("matching roles open", func(t *testing.T) {
		reader := &aeadReader{r: bytes.NewReader(stream), aead: aead}
		for _, kind := range []frameKind{frameKindHeader, frameKindData, frameKindTrailer} {
			if _, err := reader.ReadChunk(kind); err != nil {
				t.Fatalf("ReadChunk(%d): %v", kind, err)
			}
		}
	})
	t.Run("data read as trailer fails", func(t *testing.T) {
		reader := &aeadReader{r: bytes.NewReader(stream), aead: aead}
		if _, err := reader.ReadChunk(frameKindHeader); err != nil {
			t.Fatalf("ReadChunk(header): %v", err)
		}
		if _, err := reader.ReadChunk(frameKindTrailer); err == nil {
			t.Fatal("a data frame opened as the trailer")
		}
	})
	t.Run("dropped frame fails", func(t *testing.T) {
		firstFrameLen := 4 + int(binary.BigEndian.Uint32(stream[:4]))
		reader := &aeadReader{r: bytes.NewReader(stream[firstFrameLen:]), aead: aead}
		if _, err := reader.ReadChunk(frameKindData); err == nil {
			t.Fatal("a frame opened at the wrong stream position")
		}
	})
}

// TestFileHeader_RoundTripAndRejectsBadInput verifies header encoding,
// payload-kind validation, and peer-name sanitizing.
func TestFileHeader_RoundTripAndRejectsBadInput(t *testing.T) {
	encoded, err := encodeFileHeader(fileHeader{Kind: payloadKindFolder, Name: "photos", Size: 1 << 40})
	if err != nil {
		t.Fatalf("encodeFileHeader: %v", err)
	}
	decoded, err := decodeFileHeader(encoded)
	if err != nil || decoded != (fileHeader{Kind: payloadKindFolder, Name: "photos", Size: 1 << 40}) {
		t.Fatalf("decodeFileHeader = %+v, %v", decoded, err)
	}

	hostile, err := encodeFileHeader(fileHeader{Kind: payloadKindFile, Name: "../../etc/\x1b]2;x", Size: 1})
	if err != nil {
		t.Fatalf("encodeFileHeader: %v", err)
	}
	if decoded, err := decodeFileHeader(hostile); err != nil || strings.ContainsAny(decoded.Name, "/\x1b") {
		t.Fatalf("hostile name decoded as %q, %v", decoded.Name, err)
	}

	unknownKind := append([]byte(nil), encoded...)
	unknownKind[0] = 9
	for name, raw := range map[string][]byte{
		"short":         encoded[:fileHeaderFixedLen-1],
		"unknown kind":  unknownKind,
		"trailing byte": append(append([]byte(nil), encoded...), 0),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeFileHeader(raw); err == nil {
				t.Fatal("decodeFileHeader accepted malformed input")
			}
		})
	}
}
