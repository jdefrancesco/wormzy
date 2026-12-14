package transport

import (
	"context"
	"crypto/mlkem"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/flynn/noise"
	"github.com/quic-go/quic-go"
)

// Handshake
//
// After CPace key confirmation, peers run one fixed handshake on its own QUIC
// stream. There is no negotiation and nothing to downgrade:
//
//	Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s, PSK = CPace key
//	  -> psk, e        payload: ML-KEM-768 encapsulation key
//	  <- e, ee         payload: ML-KEM-768 ciphertext
//
// Both payloads travel inside Noise's AEAD, so they are encrypted and
// authenticated under keys only CPace-key holders can derive. The session
// secret then mixes the Noise keys with the ML-KEM shared secret (see
// keyschedule.go), giving a hybrid post-quantum key end to end, including
// through the relay, which terminates QUIC TLS.
const noisePrologue = "wormzy-noise-v3"

// noiseCipherSuite is the only Noise suite Wormzy speaks.
var noiseCipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

// runNoiseOverQUIC authenticates the selected QUIC peer, then runs the hybrid
// handshake and returns the session secret plus a human-verifiable SAS.
func runNoiseOverQUIC(ctx context.Context, conn *quic.Conn, initiator bool, psk []byte, timeout time.Duration) ([]byte, string, error) {
	if timeout <= 0 {
		timeout = defaultHandshakeTO
	}
	authCtx, cancelAuth := context.WithTimeout(ctx, peerConfirmationTimeout(timeout))
	defer cancelAuth()
	if err := confirmQUICPeer(authCtx, conn, initiator, psk); err != nil {
		return nil, "", err
	}
	return runNoiseOverConfirmedQUIC(ctx, conn, initiator, psk, timeout)
}

// runNoiseOverConfirmedQUIC runs the hybrid handshake on a QUIC connection
// whose peer already proved the PAKE key.
func runNoiseOverConfirmedQUIC(ctx context.Context, conn *quic.Conn, initiator bool, psk []byte, timeout time.Duration) ([]byte, string, error) {
	if timeout <= 0 {
		timeout = defaultHandshakeTO
	}
	handshakeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stream, release, err := openHandshakeStream(handshakeCtx, conn, initiator)
	if err != nil {
		return nil, "", err
	}
	defer release()

	secret, err := runHybridHandshake(stream, initiator, psk)
	if err != nil {
		return nil, "", err
	}
	sas, err := deriveSAS(secret)
	if err != nil {
		clear(secret)
		return nil, "", err
	}
	return secret, sas, nil
}

// openHandshakeStream opens (initiator) or accepts (responder) the handshake
// stream, bounds it by ctx's deadline, and cancels it if ctx ends. The
// returned release func must be called once the handshake is over.
func openHandshakeStream(ctx context.Context, conn *quic.Conn, initiator bool) (*quic.Stream, func(), error) {
	var (
		stream *quic.Stream
		err    error
	)
	if initiator {
		stream, err = conn.OpenStreamSync(ctx)
	} else {
		stream, err = conn.AcceptStream(ctx)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("open handshake stream: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := stream.SetDeadline(deadline); err != nil {
			_ = stream.Close()
			return nil, nil, fmt.Errorf("set handshake deadline: %w", err)
		}
	}
	stopCancel := context.AfterFunc(ctx, func() {
		stream.CancelRead(0)
		stream.CancelWrite(0)
	})
	release := func() {
		stopCancel()
		_ = stream.Close()
	}
	return stream, release, nil
}

// runHybridHandshake runs the Noise NNpsk0 + ML-KEM-768 handshake over rw and
// returns the 32-byte session secret.
func runHybridHandshake(rw io.ReadWriter, initiator bool, psk []byte) ([]byte, error) {
	if len(psk) != sessionSecretSize {
		return nil, errors.New("handshake requires a 32-byte PAKE key")
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:           noiseCipherSuite,
		Random:                crand.Reader,
		Pattern:               noise.HandshakeNN,
		Initiator:             initiator,
		Prologue:              []byte(noisePrologue),
		PresharedKey:          psk,
		PresharedKeyPlacement: 0,
	})
	if err != nil {
		return nil, fmt.Errorf("init noise handshake: %w", err)
	}
	if initiator {
		return runHandshakeInitiator(rw, hs)
	}
	return runHandshakeResponder(rw, hs)
}

// runHandshakeInitiator sends the ML-KEM encapsulation key in Noise message
// one and decapsulates the ciphertext carried by message two.
func runHandshakeInitiator(rw io.ReadWriter, hs *noise.HandshakeState) ([]byte, error) {
	decapsulationKey, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("generate ML-KEM key: %w", err)
	}
	msg1, _, _, err := hs.WriteMessage(nil, decapsulationKey.EncapsulationKey().Bytes())
	if err != nil {
		return nil, fmt.Errorf("write handshake message 1: %w", err)
	}
	if err := writeHandshakeFrame(rw, msg1); err != nil {
		return nil, fmt.Errorf("send handshake message 1: %w", err)
	}
	msg2, err := readHandshakeFrame(rw)
	if err != nil {
		return nil, fmt.Errorf("receive handshake message 2: %w", err)
	}
	ciphertext, toResponder, toInitiator, err := hs.ReadMessage(nil, msg2)
	if err != nil {
		return nil, fmt.Errorf("%w: handshake message 2: %v", errPeerKeyConfirmation, err)
	}
	kemSecret, err := decapsulationKey.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decapsulate ML-KEM ciphertext: %w", err)
	}
	defer clear(kemSecret)
	return deriveSessionSecret(toResponder, toInitiator, kemSecret, hs.ChannelBinding())
}

// runHandshakeResponder encapsulates to the initiator's ML-KEM key and
// returns the ciphertext in Noise message two.
func runHandshakeResponder(rw io.ReadWriter, hs *noise.HandshakeState) ([]byte, error) {
	msg1, err := readHandshakeFrame(rw)
	if err != nil {
		return nil, fmt.Errorf("receive handshake message 1: %w", err)
	}
	encodedKey, _, _, err := hs.ReadMessage(nil, msg1)
	if err != nil {
		return nil, fmt.Errorf("%w: handshake message 1: %v", errPeerKeyConfirmation, err)
	}
	encapsulationKey, err := mlkem.NewEncapsulationKey768(encodedKey)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-KEM encapsulation key: %w", err)
	}
	kemSecret, ciphertext := encapsulationKey.Encapsulate()
	defer clear(kemSecret)
	msg2, toResponder, toInitiator, err := hs.WriteMessage(nil, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("write handshake message 2: %w", err)
	}
	if err := writeHandshakeFrame(rw, msg2); err != nil {
		return nil, fmt.Errorf("send handshake message 2: %w", err)
	}
	return deriveSessionSecret(toResponder, toInitiator, kemSecret, hs.ChannelBinding())
}

// writeHandshakeFrame writes one uint16-length-prefixed handshake message.
func writeHandshakeFrame(w io.Writer, message []byte) error {
	if len(message) > maxUint16PayloadLen {
		return errors.New("handshake message too large")
	}
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(message))) // #nosec G115 -- bounded by maxUint16PayloadLen above.
	if err := writeAll(w, header[:]); err != nil {
		return err
	}
	return writeAll(w, message)
}

// readHandshakeFrame reads one uint16-length-prefixed handshake message. The
// two-byte prefix caps any allocation at 64 KiB.
func readHandshakeFrame(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	message := make([]byte, binary.BigEndian.Uint16(header[:]))
	if _, err := io.ReadFull(r, message); err != nil {
		return nil, err
	}
	return message, nil
}
