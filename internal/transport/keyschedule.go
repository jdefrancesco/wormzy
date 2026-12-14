package transport

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/flynn/noise"
	"golang.org/x/crypto/chacha20poly1305"
)

// Key schedule
//
// Every key Wormzy uses after the handshake descends from one 32-byte session
// secret, and each use gets its own HKDF label. No key is ever used for two
// purposes (for example as both an AEAD key and an HMAC key).
//
//	session secret = HKDF-SHA256(
//	    ikm  = Noise k_i2r || Noise k_r2i || ML-KEM-768 shared secret,
//	    salt = Noise handshake hash,
//	    info = sessionSecretLabel)
//
// The Noise keys already mix the CPace key (as the NNpsk0 PSK) with a fresh
// X25519 exchange. Recovering the secret from a recorded transfer therefore
// takes breaking CPace, X25519, and ML-KEM-768 together, while impersonating
// a peer takes the pairing code.
const (
	sessionSecretSize          = 32
	sessionSecretLabel         = "wormzy-v3-session-secret" // #nosec G101 -- public HKDF label, not a credential.
	fileAEADKeyLabel           = "wormzy-v3-file-aead"
	sasLabel                   = "wormzy-v3-sas"
	transferCompletionKeyLabel = "wormzy-v3-transfer-completion-mac"
	transferRecoveryMACLabel   = "wormzy-v3-transfer-recovery-mac"
	transferRecoveryKeyLabel   = "wormzy-v3-transfer-recovery-relay-psk"

	// sasModulus yields two groups of four decimal digits.
	sasModulus   = 100_000_000
	sasGroupSize = 10_000
)

var errInvalidSessionSecret = errors.New("invalid session secret")

// deriveSessionSecret combines both Noise transport keys and the ML-KEM
// shared secret into the session secret, salted with the handshake hash so
// it is bound to the exact transcript both peers saw.
func deriveSessionSecret(initiatorToResponder, responderToInitiator *noise.CipherState, kemSecret, handshakeHash []byte) ([]byte, error) {
	if initiatorToResponder == nil || responderToInitiator == nil {
		return nil, errors.New("noise handshake did not complete")
	}
	if len(kemSecret) == 0 || len(handshakeHash) == 0 {
		return nil, errors.New("hybrid handshake is missing key material")
	}
	k1 := initiatorToResponder.UnsafeKey()
	k2 := responderToInitiator.UnsafeKey()
	ikm := make([]byte, 0, len(k1)+len(k2)+len(kemSecret))
	ikm = append(ikm, k1[:]...)
	ikm = append(ikm, k2[:]...)
	ikm = append(ikm, kemSecret...)
	defer clear(ikm)
	clear(k1[:])
	clear(k2[:])
	secret, err := hkdf.Key(sha256.New, ikm, handshakeHash, sessionSecretLabel, sessionSecretSize)
	if err != nil {
		return nil, fmt.Errorf("derive session secret: %w", err)
	}
	return secret, nil
}

// deriveSubkey expands a 32-byte key for one labeled purpose.
func deriveSubkey(sessionSecret []byte, label string) ([]byte, error) {
	if len(sessionSecret) != sessionSecretSize {
		return nil, errInvalidSessionSecret
	}
	key, err := hkdf.Expand(sha256.New, sessionSecret, label, sessionSecretSize)
	if err != nil {
		return nil, fmt.Errorf("derive %s: %w", label, err)
	}
	return key, nil
}

// newFileAEAD returns the XChaCha20-Poly1305 cipher for the file stream.
func newFileAEAD(sessionSecret []byte) (cipherAEAD, error) {
	key, err := deriveSubkey(sessionSecret, fileAEADKeyLabel)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("init file cipher: %w", err)
	}
	return aead, nil
}

// deriveSAS returns the short authentication string both people can compare
// ("1234-5678"). Reducing 64 random bits modulo 10^8 leaves a bias below
// 10^-11, far smaller than the chance of guessing the string.
func deriveSAS(sessionSecret []byte) (string, error) {
	key, err := deriveSubkey(sessionSecret, sasLabel)
	if err != nil {
		return "", err
	}
	value := binary.BigEndian.Uint64(key[:8]) % sasModulus
	return fmt.Sprintf("%04d-%04d", value/sasGroupSize, value%sasGroupSize), nil
}
