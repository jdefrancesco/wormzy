package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jdefrancesco/wormzy/internal/rendezvous"
	"github.com/pion/ice/v4"
	"github.com/quic-go/quic-go"
)

// TestTransferRecovery_Authentication rejects altered, replayed, and malformed restart requests.
func TestTransferRecovery_Authentication(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 32)
	message, err := newTransferRecoveryMessage(testPairingCode, "recv", key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	unknownField := append(append([]byte(nil), raw[:len(raw)-1]...), []byte(`,"attempt":2}`)...)
	for _, tc := range []struct {
		name string
		raw  []byte
		code string
		role string
		key  []byte
		ok   bool
	}{
		{name: "valid", raw: raw, code: testPairingCode, role: "recv", key: key, ok: true},
		{name: "wrong role", raw: raw, code: testPairingCode, role: "send", key: key},
		{name: "wrong code", raw: raw, code: "23j-kmz", role: "recv", key: key},
		{name: "previous Noise attempt", raw: raw, code: testPairingCode, role: "recv", key: bytes.Repeat([]byte{1}, 32)},
		{name: "missing key", raw: raw, code: testPairingCode, role: "recv"},
		{name: "forged", raw: []byte(`{"role":"recv","mac":"00"}`), code: testPairingCode, role: "recv", key: key},
		{name: "unknown field", raw: unknownField, code: testPairingCode, role: "recv", key: key},
		{name: "trailing JSON", raw: append(append([]byte(nil), raw...), []byte(`{}`)...), code: testPairingCode, role: "recv", key: key},
		{name: "oversized", raw: bytes.Repeat([]byte{' '}, maxTransferRecoverySize+1), code: testPairingCode, role: "recv", key: key},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyTransferRecoveryMessage(tc.raw, tc.code, tc.role, tc.key)
			if (err == nil) != tc.ok {
				t.Fatalf("verification error = %v; want valid=%t", err, tc.ok)
			}
		})
	}
	recoveryKey, err := deriveRelayRecoveryKey(key)
	if err != nil {
		t.Fatalf("deriveRelayRecoveryKey: %v", err)
	}
	if len(recoveryKey) != 32 || bytes.Equal(key, recoveryKey) {
		t.Fatal("relay recovery key was not separated from the session key")
	}
	if deriveRelaySessionID(key) == deriveRelaySessionID(recoveryKey) {
		t.Fatal("restart reused the initial relay identity")
	}
}

// TestTransferRecovery_Eligibility limits automatic restart to network loss while file bytes are in flight.
func TestTransferRecovery_Eligibility(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		file bool
		want bool
	}{
		{name: "ICE pair lost", err: ice.ErrNoCandidatePairs, file: true, want: true},
		{name: "ICE closed", err: ice.ErrClosed, file: true, want: true},
		{name: "QUIC idle timeout", err: &quic.IdleTimeoutError{}, file: true, want: true},
		{name: "QUIC reset", err: &quic.StatelessResetError{}, file: true, want: true},
		{name: "peer restarting", err: &quic.ApplicationError{Remote: true, ErrorCode: transferRecoveryCode}, file: true, want: true},
		{name: "peer application failure", err: &quic.ApplicationError{Remote: true, ErrorCode: 9}, file: true},
		{name: "protocol violation", err: &quic.TransportError{ErrorCode: quic.ProtocolViolation}, file: true},
		{name: "storage timeout", err: &fs.PathError{Op: "write", Path: "target", Err: &quic.IdleTimeoutError{}}, file: true},
		{name: "integrity failure", err: errors.New("digest mismatch"), file: true},
		{name: "truncated frame", err: io.ErrUnexpectedEOF, file: true},
		{name: "caller cancellation", err: context.Canceled, file: true},
		{name: "receipt timeout", err: &quic.IdleTimeoutError{}},
		{name: "handshake pair loss", err: ice.ErrNoCandidatePairs},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.err
			if tc.file {
				err = &fileTransferError{err: fmt.Errorf("wrapped: %w", err)}
			}
			if got := recoverableFileTransferError(err); got != tc.want {
				t.Fatalf("recoverable = %t; want %t for %v", got, tc.want, err)
			}
		})
	}
}

// TestTransferRecovery_PeerRequestDoesNotMaskFailure covers local errors racing a valid restart request.
func TestTransferRecovery_PeerRequestDoesNotMaskFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "request canceled operation", err: context.Canceled, want: true},
		{name: "request canceled stream", err: &quic.StreamError{ErrorCode: 0}, want: true},
		{name: "remote reset", err: &quic.StreamError{Remote: true, ErrorCode: 0}},
		{name: "disk write", err: &fs.PathError{Op: "write", Path: "target", Err: fs.ErrPermission}},
		{name: "disk cancellation", err: &fs.PathError{Op: "write", Path: "target", Err: context.Canceled}},
		{name: "integrity", err: errors.New("digest mismatch")},
		{name: "authentication", err: errors.New("cipher: message authentication failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := eligibleTransferRecovery(&fileTransferError{err: tc.err}, true); got != tc.want {
				t.Fatalf("eligibility = %t; want %t", got, tc.want)
			}
		})
	}
}

type recoveryFaultReporter struct {
	t              *testing.T
	mu             sync.Mutex
	interrupt      func()
	interrupted    bool
	restarts       int
	interruptAt    string
	logs           []string
	interruptRelay func()
}

// Logf records restart transitions while keeping progress output small in fault tests.
func (r *recoveryFaultReporter) Logf(format string, args ...interface{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	line := fmt.Sprintf(format, args...)
	r.logs = append(r.logs, line)
	if strings.Contains(line, "restarting file from byte zero") {
		r.restarts++
	}
	r.t.Log(line)
}

// Stage injects a single path failure only after the file stream makes progress.
func (r *recoveryFaultReporter) Stage(stage Stage, state StageState, detail string) {
	r.mu.Lock()
	var interrupt func()
	if stage == StageTransfer && state == StageStateRunning &&
		strings.HasPrefix(detail, r.interruptAt) && r.interrupt != nil && !r.interrupted {
		r.interrupted = true
		interrupt = r.interrupt
	} else if stage == StageTransfer && state == StageStateRunning &&
		strings.HasPrefix(detail, r.interruptAt) && r.restarts > 0 && r.interruptRelay != nil {
		interrupt = r.interruptRelay
		r.interruptRelay = nil
	}
	r.mu.Unlock()
	if interrupt != nil {
		interrupt()
	}
}

// TestTransferRecovery_ICEToRelay breaks an established ICE carrier and checks one full authenticated restart.
func TestTransferRecovery_ICEToRelay(t *testing.T) {
	for _, failedRole := range []string{"send", "recv"} {
		t.Run(failedRole, func(t *testing.T) {
			testTransferRecovery(t, failedRole, "", true)
		})
	}
}

// TestTransferRecovery_RelayFailureStops verifies a second path failure cannot start another retry.
func TestTransferRecovery_RelayFailureStops(t *testing.T) {
	for _, phase := range []string{"setup", "stream"} {
		t.Run(phase, func(t *testing.T) {
			testTransferRecovery(t, "send", phase, true)
		})
	}
}

// TestTransferRecovery_NoFailure confirms a normal transfer does not restart and joins its mailbox watcher.
func TestTransferRecovery_NoFailure(t *testing.T) {
	testTransferRecovery(t, "", "", true)
}

// TestTransferRecovery_OlderPeer preserves compatibility and explains why a failed path cannot recover.
func TestTransferRecovery_OlderPeer(t *testing.T) {
	testTransferRecovery(t, "send", "", false)
}

// testTransferRecovery exercises both peers through real ICE, relay, Noise, file IO, and receipts.
func testTransferRecovery(t *testing.T, failedRole, relayFailurePhase string, recoverySupported bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	serverCtx, stopServer := context.WithCancel(ctx)
	defer stopServer()
	serverDone := make(chan error, 1)
	server := &RelayServer{PairIdleTimeout: 5 * time.Second, PairLifetime: time.Minute}
	go func() { serverDone <- server.serve(serverCtx, udpConn) }()
	defer func() {
		stopServer()
		<-serverDone
	}()
	_, srcPath, recvDir := preparePathTransferFiles(t, "recovery.bin")
	data := bytes.Repeat([]byte("wormzy-recovery-payload\n"), 128*1024)
	if err := os.WriteFile(srcPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	// A preexisting destination must survive both the interruption and restart.
	existing := filepath.Join(recvDir, "recovery.bin")
	if err := os.WriteFile(existing, []byte("keep existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	toReceiver, toSender := make(chan mailboxMessage, 8), make(chan mailboxMessage, 8)
	mailboxes := map[string]mailbox{
		"send": newProtocolMailbox(&iceTestMailbox{outbound: toReceiver, inbound: toSender}),
		"recv": newProtocolMailbox(&iceTestMailbox{outbound: toSender, inbound: toReceiver}),
	}
	psk := bytes.Repeat([]byte{0x7b}, 32)
	peer := rendezvous.SelfInfo{Features: []string{featureICEv1, featureTransferCompletionV1, featureTransferRecoveryV1}}
	if !recoverySupported {
		peer.Features = peer.Features[:2]
	}
	results := make(chan pathTransferResult, 2)
	reporters := map[string]*recoveryFaultReporter{}
	for _, role := range []string{"send", "recv"} {
		reporters[role] = &recoveryFaultReporter{t: t, interruptAt: "Sending "}
		if role == "recv" {
			reporters[role].interruptAt = "Receiving "
		}
	}
	var clients sync.WaitGroup
	defer func() {
		cancel()
		clients.Wait()
	}()
	for _, role := range []string{"send", "recv"} {
		clients.Add(1)
		go func(role string) {
			defer clients.Done()
			cfg := pathTransferConfig(role, srcPath, recvDir)
			cfg.RelayAddr = udpConn.LocalAddr().String()
			rep := reporters[role]
			session, err := attemptICEQUICSession(ctx, cfg, mailboxes[role], rep, peer, testPairingCode, psk, nil)
			if err != nil {
				results <- pathTransferResult{mode: role, err: err}
				return
			}
			defer session.cleanup()
			if role == failedRole {
				rep.interrupt = session.cleanup
			}
			if relayFailurePhase == "setup" && role == failedRole {
				original := rep.interrupt
				rep.interrupt = func() {
					original()
					stopServer()
				}
			}
			if relayFailurePhase == "stream" && role == failedRole {
				rep.interruptRelay = stopServer
			}
			stats := transferStats{Mode: role, Transport: "p2p", Candidate: "ice-p2p", DirectOutcome: "won"}
			res, err := transferEstablishedQUICSession(ctx, cfg, rep, session.conn, session.initiated, false,
				mailboxes[role], rendezvous.SelfInfo{}, peer, testPairingCode, psk, &stats)
			if err == nil {
				_, err = validateAndSanitizeTransferStats(role, stats)
			}
			results <- pathTransferResult{mode: role, res: res, err: err}
		}(role)
	}
	if relayFailurePhase == "" && recoverySupported {
		candidate, transport := "relay", "relay"
		if failedRole == "" {
			candidate, transport = "ice-p2p", "p2p"
		}
		assertPathTransferResults(t, results, data, candidate, transport)
	} else {
		for range 2 {
			result := <-results
			wantError := "relay recovery"
			if !recoverySupported {
				wantError = "updating Wormzy on both devices"
			}
			if result.err == nil || !strings.Contains(result.err.Error(), wantError) {
				t.Fatalf("%s error = %v; want bounded relay recovery failure", result.mode, result.err)
			}
		}
	}
	for role, rep := range reporters {
		rep.mu.Lock()
		restarts := rep.restarts
		rep.mu.Unlock()
		want := 1
		if relayFailurePhase == "setup" || failedRole == "" || !recoverySupported {
			want = 0
		}
		if restarts != want {
			t.Fatalf("%s restart count = %d; want %d", role, restarts, want)
		}
	}
	entries, err := os.ReadDir(recvDir)
	if err != nil {
		t.Fatal(err)
	}
	wantFiles := 2
	if relayFailurePhase != "" || !recoverySupported {
		wantFiles = 1
	}
	if len(entries) != wantFiles {
		t.Fatalf("destination contains %d files; want %d without abandoned partial downloads", len(entries), wantFiles)
	}
	got, err := os.ReadFile(existing)
	if err != nil || string(got) != "keep existing" {
		t.Fatalf("existing destination changed: %q, %v", got, err)
	}
}
