package transport

import (
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/http"
	"time"
)

// TLS policy
//
// Wormzy controls both ends of every QUIC connection (peer to peer and
// client to relay), so those accept exactly one configuration: TLS 1.3 with
// the hybrid post-quantum X25519MLKEM768 key exchange and an Ed25519
// certificate. TLS 1.3 cipher suites are not configurable in Go; every one
// it offers is an AEAD (AES-GCM or ChaCha20-Poly1305).
//
// QUIC certificates are throwaway: clients skip verification because the PAKE
// key confirmation and the hybrid handshake authenticate the peer. The QUIC
// TLS layer only hides transport metadata from the network.
//
// The HTTPS mailbox may sit behind an ordinary reverse proxy, so its client
// also accepts plain X25519, but it still requires TLS 1.3 and never offers
// NIST curves.
var (
	quicCurvePreferences    = []tls.CurveID{tls.X25519MLKEM768}
	mailboxCurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
)

const (
	quicCertificateLifetime = 24 * time.Hour
	quicCertificateBackdate = time.Hour
	quicCertificateName     = "wormzy-quic"
	certificateSerialBits   = 128
)

// newQUICServerTLS returns a server TLS config with a fresh Ed25519
// certificate that offers only nextProto.
func newQUICServerTLS(nextProto string) (*tls.Config, error) {
	certificate, err := newThrowawayCertificate()
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates:           []tls.Certificate{certificate},
		MinVersion:             tls.VersionTLS13,
		CurvePreferences:       quicCurvePreferences,
		NextProtos:             []string{nextProto},
		SessionTicketsDisabled: true,
	}, nil
}

// newQUICClientTLS returns the client TLS config for wormzy QUIC peers and
// relays. Verification is skipped on purpose; see the TLS policy above.
func newQUICClientTLS(nextProto string) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 -- PAKE key confirmation and the hybrid handshake authenticate the peer.
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   quicCurvePreferences,
		NextProtos:         []string{nextProto},
	}
}

// newThrowawayCertificate creates a short-lived self-signed Ed25519
// certificate for one QUIC listener.
func newThrowawayCertificate() (tls.Certificate, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate QUIC certificate key: %w", err)
	}
	serial, err := crand.Int(crand.Reader, new(big.Int).Lsh(big.NewInt(1), certificateSerialBits))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate QUIC certificate serial: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: quicCertificateName},
		NotBefore:             now.Add(-quicCertificateBackdate),
		NotAfter:              now.Add(quicCertificateLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(crand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create QUIC certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: privateKey}, nil
}

// newMailboxTransport returns an HTTP transport whose TLS client follows the
// mailbox policy: TLS 1.3 only, hybrid post-quantum key exchange preferred.
func newMailboxTransport() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	tlsConfig := &tls.Config{}
	if transport.TLSClientConfig != nil {
		tlsConfig = transport.TLSClientConfig.Clone()
	}
	tlsConfig.MinVersion = tls.VersionTLS13
	tlsConfig.CurvePreferences = mailboxCurvePreferences
	transport.TLSClientConfig = tlsConfig
	return transport
}
