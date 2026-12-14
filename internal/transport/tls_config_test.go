package transport

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// tlsHandshakePair runs a TLS handshake between server and client configs
// over an in-memory pipe and returns the client's result.
func tlsHandshakePair(t *testing.T, server, client *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	_ = serverConn.SetDeadline(deadline)
	_ = clientConn.SetDeadline(deadline)
	defer serverConn.Close()
	defer clientConn.Close()
	go func() {
		tlsServer := tls.Server(serverConn, server)
		if tlsServer.Handshake() != nil {
			_ = serverConn.Close()
		}
	}()
	tlsClient := tls.Client(clientConn, client)
	err := tlsClient.Handshake()
	return tlsClient.ConnectionState(), err
}

// TestQUICTLS_NegotiatesOnlyHybridPostQuantum verifies wormzy peers agree on
// TLS 1.3 with X25519MLKEM768 and an Ed25519 certificate, and that a client
// offering only classical key exchange or TLS 1.2 is refused.
func TestQUICTLS_NegotiatesOnlyHybridPostQuantum(t *testing.T) {
	server, err := newQUICServerTLS(alpn)
	if err != nil {
		t.Fatalf("newQUICServerTLS: %v", err)
	}

	state, err := tlsHandshakePair(t, server, newQUICClientTLS(alpn))
	if err != nil {
		t.Fatalf("wormzy handshake: %v", err)
	}
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 || state.NegotiatedProtocol != alpn {
		t.Fatalf("negotiated version=%x curve=%v alpn=%q", state.Version, state.CurveID, state.NegotiatedProtocol)
	}
	if _, ok := state.PeerCertificates[0].PublicKey.(ed25519.PublicKey); !ok {
		t.Fatalf("certificate key is %T; want Ed25519", state.PeerCertificates[0].PublicKey)
	}

	downgrades := map[string]func(*tls.Config){
		"classical X25519 only": func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} },
		"NIST P-256 only":       func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} },
		"TLS 1.2 only":          func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 },
		"other protocol":        func(c *tls.Config) { c.NextProtos = []string{"p2p-wormzy-2"} },
	}
	for name, downgrade := range downgrades {
		t.Run(name, func(t *testing.T) {
			client := newQUICClientTLS(alpn)
			client.MinVersion = 0
			downgrade(client)
			if _, err := tlsHandshakePair(t, server, client); err == nil {
				t.Fatal("server accepted a downgraded client")
			}
		})
	}
}

// TestQUICTLS_CertificateIsShortLived verifies throwaway certificates expire
// quickly and carry only the signing key usage.
func TestQUICTLS_CertificateIsShortLived(t *testing.T) {
	certificate, err := newThrowawayCertificate()
	if err != nil {
		t.Fatalf("newThrowawayCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	if lifetime := leaf.NotAfter.Sub(leaf.NotBefore); lifetime > quicCertificateLifetime+quicCertificateBackdate {
		t.Fatalf("certificate lifetime %v exceeds policy", lifetime)
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("key usage = %v; want digital signature only", leaf.KeyUsage)
	}
}

// TestMailboxTLS_RefusesTLS12 verifies the mailbox client never falls back
// below TLS 1.3.
func TestMailboxTLS_RefusesTLS12(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()

	transport := newMailboxTransport()
	transport.TLSClientConfig.RootCAs = server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	if resp, err := client.Get(server.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("mailbox client accepted a TLS 1.2 server")
	}
	if transport.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %x; want TLS 1.3", transport.TLSClientConfig.MinVersion)
	}
}
