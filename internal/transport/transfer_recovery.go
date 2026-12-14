package transport

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"strconv"

	"github.com/jdefrancesco/wormzy/internal/rendezvous"
	"github.com/pion/ice/v4"
	"github.com/quic-go/quic-go"
)

const (
	featureTransferRecoveryV1 = "transfer-recovery-v1"
	transferRecoveryType      = "transfer-recovery-v1"
	transferRecoveryCode      = quic.ApplicationErrorCode(0x575a03)
	maxTransferRecoverySize   = 1024
)

var errPeerRequestsRecovery = errors.New("peer requested authenticated relay recovery")

// transferRecoveryMessage asks the peer to restart the transfer through the
// relay. MAC binds role and pairing code under the current attempt's file
// key. That key is unique to one Noise handshake, so the mailbox can neither
// forge a restart nor replay one from an earlier attempt.
type transferRecoveryMessage struct {
	Role string `json:"role"`
	MAC  string `json:"mac"`
}

// fileTransferError marks a failure in the file stream itself, as opposed
// to setup or completion. Only these failures are eligible for relay
// recovery.
type fileTransferError struct {
	err error
}

// Error reports the underlying file-stream failure without changing user-visible diagnostics.
func (e *fileTransferError) Error() string { return e.err.Error() }

// Unwrap preserves typed network errors for recovery eligibility and telemetry.
func (e *fileTransferError) Unwrap() error { return e.err }

// transferWithRelayRecovery makes one coordinated relay restart after a direct file-stream failure.
// Completion failures are excluded because the receiver may already have kept a verified file.
func transferWithRelayRecovery(
	ctx context.Context,
	cfg Config,
	rep Reporter,
	conn *quic.Conn,
	mbox mailbox,
	peer rendezvous.SelfInfo,
	code string,
	sessionKey []byte,
	stats *transferStats,
) (res *Result, finalErr error) {
	defer func() {
		if finalErr != nil {
			rep.Stage(StageTransfer, StageStateError, finalErr.Error())
		}
	}()
	canRecover := stats.Transport == "p2p" && mbox != nil && cfg.relayCandidateAddr() != "" &&
		peerSupportsFeature(peer, featureTransferRecoveryV1)
	if !canRecover {
		res, err := transferEncryptedFileSession(ctx, cfg, rep, conn, peer, code, sessionKey, stats)
		if stats.Transport == "p2p" && recoverableFileTransferError(err) &&
			!peerSupportsFeature(peer, featureTransferRecoveryV1) {
			return nil, fmt.Errorf("%w; automatic relay recovery requires updating Wormzy on both devices", err)
		}
		return res, err
	}

	transferCtx, cancelTransfer := context.WithCancelCause(ctx)
	defer cancelTransfer(nil)
	watchCtx, cancelWatch := context.WithCancel(ctx)
	peerReady := make(chan error, 1)
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		message, err := receiveMailboxType(watchCtx, mbox, transferRecoveryType)
		if err == nil {
			err = verifyTransferRecoveryMessage(message.Body, code, oppositeRole(cfg.Mode), sessionKey)
			if err == nil {
				cancelTransfer(errPeerRequestsRecovery)
			} else {
				// An unauthenticated mailbox message must never trigger a restart.
				cancelTransfer(err)
			}
		}
		peerReady <- err
	}()
	defer func() {
		cancelWatch()
		<-watchDone
	}()

	res, err := transferEncryptedFileSession(transferCtx, cfg, rep, conn, peer, code, sessionKey, stats)
	if err == nil {
		return res, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	cause := context.Cause(transferCtx)
	if cause != nil && !errors.Is(cause, errPeerRequestsRecovery) {
		return nil, cause
	}
	if !eligibleTransferRecovery(err, errors.Is(cause, errPeerRequestsRecovery)) {
		return nil, err
	}

	rep.Logf("transfer/recovery direct stream interrupted: %v", err)
	rep.Stage(StageTransfer, StageStateRunning, "connection interrupted; coordinating relay restart (1/1)")
	recoveryCtx, cancelRecovery := context.WithTimeout(ctx, cfg.HandshakeTimeout)
	defer cancelRecovery()
	ready, messageErr := newTransferRecoveryMessage(code, cfg.Mode, sessionKey)
	if messageErr != nil {
		return nil, messageErr
	}
	if sendErr := mbox.Send(recoveryCtx, transferRecoveryType, ready); sendErr != nil {
		return nil, fmt.Errorf("direct transfer interrupted (%v); relay recovery signaling failed: %w", err, sendErr)
	}
	// Close the failed carrier, while the independent mailbox wakes the other
	// peer even when QUIC packets can no longer cross the original path.
	_ = conn.CloseWithError(transferRecoveryCode, "wormzy relay recovery")
	select {
	case peerErr := <-peerReady:
		if peerErr != nil {
			return nil, fmt.Errorf("relay recovery agreement failed: %w", peerErr)
		}
	case <-recoveryCtx.Done():
		return nil, fmt.Errorf("relay recovery timed out waiting for peer: %w", recoveryCtx.Err())
	}
	// Both file-stream calls have now unwound, removing incomplete downloads.
	recoveryKey, keyErr := deriveRelayRecoveryKey(sessionKey)
	if keyErr != nil {
		return nil, fmt.Errorf("relay recovery key derivation failed: %w", keyErr)
	}
	defer clear(recoveryKey)
	relayConn, carrier, dialErr := dialRelay(recoveryCtx, cfg.relayCandidateAddr(), cfg)
	if dialErr != nil {
		return nil, fmt.Errorf("relay recovery connection failed: %w", dialErr)
	}
	defer func() {
		_ = relayConn.CloseWithError(0, "wormzy recovery finished")
		_ = carrier.Close()
		_ = carrier.Conn.Close()
	}()
	if registerErr := registerRelay(recoveryCtx, relayConn, cfg.Mode, recoveryKey); registerErr != nil {
		return nil, fmt.Errorf("relay recovery registration failed: %w", registerErr)
	}
	if confirmErr := confirmQUICPeer(recoveryCtx, relayConn, cfg.Mode == "send", recoveryKey); confirmErr != nil {
		return nil, fmt.Errorf("relay recovery peer authentication failed: %w", confirmErr)
	}
	rep.Stage(StageQUIC, StageStateDone, "relay recovery")
	rep.Stage(StageNoise, StageStateRunning, "authenticating relay restart")
	retrySessionKey, sas, noiseErr := runNoiseOverConfirmedQUIC(recoveryCtx, relayConn, cfg.Mode == "send", recoveryKey, cfg.HandshakeTimeout)
	if noiseErr != nil {
		return nil, fmt.Errorf("relay recovery Noise handshake failed: %w", noiseErr)
	}
	// Release the setup deadline before transferring; stream idle deadlines and
	// caller cancellation bound the restarted file just as in the first attempt.
	cancelRecovery()
	stats.Transport = "relay"
	stats.Candidate = "relay"
	stats.DirectSummary += "; transfer-recovery=relay"
	rep.Logf("transfer/recovery restarting file from byte zero over relay (1/1)")
	rep.Stage(StageNoise, StageStateDone, fmt.Sprintf("confirm SAS %s", sas))
	rep.Stage(StageTransfer, StageStateRunning, "restarting file from 0% over relay (1/1)")
	res, retryErr := transferEncryptedFileSession(ctx, cfg, rep, relayConn, peer, code, retrySessionKey, stats)
	if retryErr != nil {
		return nil, fmt.Errorf("relay recovery failed after one restart: %w", retryErr)
	}
	return res, nil
}

// recoverableFileTransferError accepts transport loss during file streaming, never storage or integrity errors.
func recoverableFileTransferError(err error) bool {
	var streamFailure *fileTransferError
	if !errors.As(err, &streamFailure) {
		return false
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) || errors.Is(err, context.Canceled) {
		return false
	}
	var applicationErr *quic.ApplicationError
	if errors.As(err, &applicationErr) {
		return applicationErr.Remote && applicationErr.ErrorCode == transferRecoveryCode
	}
	var resetErr *quic.StatelessResetError
	if errors.As(err, &resetErr) {
		return true
	}
	var transportErr *quic.TransportError
	if errors.As(err, &transportErr) {
		return transportErr.ErrorCode == quic.NoViablePathError
	}
	// QUIC protocol and application errors also match net.ErrClosed, so their
	// explicit exclusions above must precede this general connection-loss check.
	if errors.Is(err, ice.ErrNoCandidatePairs) || errors.Is(err, ice.ErrClosed) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var networkErr net.Error
	return errors.As(err, &networkErr) && networkErr.Timeout()
}

// eligibleTransferRecovery additionally accepts cancellation caused by a verified peer request.
// A concurrent storage or integrity error must still stop the transfer.
func eligibleTransferRecovery(err error, peerRequested bool) bool {
	if recoverableFileTransferError(err) {
		return true
	}
	if !peerRequested {
		return false
	}
	var streamFailure *fileTransferError
	var pathErr *fs.PathError
	if !errors.As(err, &streamFailure) || errors.As(err, &pathErr) {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	var streamErr *quic.StreamError
	return errors.As(err, &streamErr) && !streamErr.Remote && streamErr.ErrorCode == 0
}

// newTransferRecoveryMessage binds a role's restart agreement to the current session secret.
func newTransferRecoveryMessage(code, role string, sessionKey []byte) (transferRecoveryMessage, error) {
	if code == "" || validateMailboxRole(role) != nil || len(sessionKey) != sessionSecretSize {
		return transferRecoveryMessage{}, errors.New("invalid transfer recovery authentication material")
	}
	mac, err := transferRecoveryMAC(code, role, sessionKey)
	if err != nil {
		return transferRecoveryMessage{}, err
	}
	return transferRecoveryMessage{Role: role, MAC: mac}, nil
}

// verifyTransferRecoveryMessage rejects malformed, forged, wrong-role, and stale-attempt agreements.
func verifyTransferRecoveryMessage(raw json.RawMessage, code, role string, sessionKey []byte) error {
	var message transferRecoveryMessage
	if err := decodeStrictICEMessage(raw, maxTransferRecoverySize, &message); err != nil {
		return fmt.Errorf("decode transfer recovery: %w", err)
	}
	want, err := newTransferRecoveryMessage(code, role, sessionKey)
	if err != nil {
		return err
	}
	gotMAC, err := hex.DecodeString(message.MAC)
	wantMAC, _ := hex.DecodeString(want.MAC)
	if message.Role != role || err != nil || len(gotMAC) != sha256.Size || !hmac.Equal(gotMAC, wantMAC) {
		return errors.New("transfer recovery authentication failed")
	}
	return nil
}

// transferRecoveryMAC authenticates the role and pairing code with
// unambiguous field lengths, under a key reserved for recovery messages.
func transferRecoveryMAC(code, role string, sessionKey []byte) (string, error) {
	key, err := deriveSubkey(sessionKey, transferRecoveryMACLabel)
	if err != nil {
		return "", err
	}
	defer clear(key)
	mac := hmac.New(sha256.New, key)
	for _, field := range []string{code, role} {
		_, _ = mac.Write([]byte(strconv.Itoa(len(field))))
		_, _ = mac.Write([]byte{':'})
		_, _ = mac.Write([]byte(field))
	}
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// deriveRelayRecoveryKey derives the PAKE-equivalent key that authenticates
// the relay restart, separate from every key used before the restart.
func deriveRelayRecoveryKey(sessionKey []byte) ([]byte, error) {
	return deriveSubkey(sessionKey, transferRecoveryKeyLabel)
}
