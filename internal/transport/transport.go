package transport

import (
	"context"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	cpace "filippo.io/cpace"
	"github.com/jdefrancesco/wormzy/internal/rendezvous"
	"github.com/jdefrancesco/wormzy/internal/stun"
	"github.com/quic-go/quic-go"
)

const (
	alpn = "p2p-wormzy-3"
	// defaultRelay is the baked-in rendezvous/mailbox endpoint. Users can override
	// via CLI flag or environment (WORMZY_RELAY_URL / WORMZY_RELAY).
	defaultRelay              = "https://relay.wormzy.io"
	defaultRelayUDPPort       = 3478
	defaultHandshakeTO        = 90 * time.Second
	defaultTransferIdleTO     = 5 * time.Minute
	relayFallbackDelay        = 4 * time.Second
	relayRetryDelay           = 3 * time.Second
	relayAttemptTimeout       = 6 * time.Second
	statsReportTimeout        = 5 * time.Second
	mailboxLeaseInterval      = 2 * time.Minute
	mailboxLeaseRequestTO     = 10 * time.Second
	peerConfirmationNonceSize = 32
	peerConfirmationPreface   = "wormzy-peer-confirm-v3"

	// Wire-format sizing limits.
	maxUint16PayloadLen = (1 << 16) - 1
)

var (
	errPeerKeyConfirmation = errors.New("peer key confirmation failed")
	// errCodeMismatch means the two sides derived different PAKE keys: a typo
	// in the code, or someone else trying to guess it.
	errCodeMismatch = errors.New("pairing codes do not match")
)

// Config controls how a Wormzy transfer session behaves.
type Config struct {
	// Mode is "send" or "recv"; anything else fails validation.
	Mode string
	// FilePath is the regular file to send. Ignored when receiving.
	FilePath string
	// Code is the pairing code. Senders leave it empty to generate a fresh
	// one; receivers must supply the code shown by the sender.
	Code string
	// RelayAddr is the mailbox endpoint (HTTPS in production). Its host also
	// supplies the default UDP address of the custom relay fallback.
	RelayAddr string
	// RelayPin optionally pins the mailbox TLS certificate by the base64
	// SHA-256 digest of its SPKI. The pin adds to normal verification.
	RelayPin    string
	STUNServers []string
	// TURNServers holds authenticated TURN URI strings used by ICE (for example:
	// "turn:user:pass@turn.example.com:3478?transport=udp").
	TURNServers []string
	// HandshakeTimeout bounds connection setup: rendezvous, NAT traversal,
	// and the Noise handshake, including a relay recovery restart.
	HandshakeTimeout time.Duration
	// IdleTimeout aborts a file stream that makes no progress for this long.
	IdleTimeout time.Duration
	// Loopback restricts candidates to localhost for development testing.
	Loopback bool
	// DisableUPnP skips router port mapping on the legacy UDP socket.
	DisableUPnP bool
	// DownloadDir is where received files land. Empty means the current
	// working directory.
	DownloadDir string
}

// Result reports information about the established session.
type Result struct {
	Code     string
	Peer     rendezvous.SelfInfo
	Mode     string
	FilePath string
	FileSize int64
	// FileHash is the hex-encoded BLAKE3-256 digest both peers verified.
	FileHash string
	// Transport is "p2p" or "relay", describing the path the file used.
	Transport string
	// Candidate describes the winning candidate, for diagnostics.
	Candidate string
}

// Stage names a user-visible phase of a transfer session.
type Stage string

const (
	StageSTUN       Stage = "stun"
	StageRendezvous Stage = "rendezvous"
	StageQUIC       Stage = "quic"
	StageNoise      Stage = "noise"
	StageTransfer   Stage = "transfer"
)

// StageState is the lifecycle position of a single Stage.
type StageState int

const (
	StageStatePending StageState = iota
	StageStateRunning
	StageStateDone
	StageStateError
)

// Reporter receives progress from a running session: free-form log lines
// through Logf and structured stage transitions through Stage. Implementations
// must be safe to call from multiple goroutines.
type Reporter interface {
	Logf(format string, args ...interface{})
	Stage(stage Stage, state StageState, detail string)
}

// ReporterFunc adapts a function into a Reporter with no-op stage updates.
type ReporterFunc func(format string, args ...interface{})

// Logf forwards the formatted line to f. A nil ReporterFunc discards it.
func (f ReporterFunc) Logf(format string, args ...interface{}) {
	if f == nil {
		return
	}
	f(format, args...)
}

// Stage is a no-op; ReporterFunc only carries log lines.
func (f ReporterFunc) Stage(stage Stage, state StageState, detail string) {}

// Run executes a full rendezvous and NAT traversal flow for the configured mode.
// It claims the pairing code before discovery, tries direct ICE, then falls back
// through legacy direct candidates and the relay before streaming the file.
func Run(ctx context.Context, cfg Config, rep Reporter) (res *Result, finalErr error) {
	reporter := rep
	if reporter == nil {
		reporter = ReporterFunc(func(string, ...interface{}) {})
	}
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	started := time.Now()
	reporter.Stage(StageRendezvous, StageStateRunning, "dialing relay")
	mbox, err := newMailbox(ctx, cfg)
	if err != nil {
		reporter.Stage(StageRendezvous, StageStateError, err.Error())
		return nil, err
	}
	mbox = newProtocolMailbox(mbox)
	defer mbox.Close()

	claimCtx, cancelClaim := context.WithTimeout(ctx, cfg.HandshakeTimeout)
	code, err := claimPairingCode(claimCtx, cfg, reporter, mbox)
	cancelClaim()
	if err != nil {
		reporter.Stage(StageRendezvous, StageStateError, err.Error())
		return nil, err
	}
	stats := transferStats{Mode: cfg.Mode}
	var sessionCleanup func()
	defer func() {
		finalizeTransfer(mbox, stats, res, finalErr, started, sessionCleanup, reporter)
	}()

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	defer udpConn.Close()
	reporter.Logf("udp/listen %s", udpConn.LocalAddr())

	self := rendezvous.SelfInfo{
		Local: localEndpoint(udpConn),
		Features: []string{
			featureICEv1,
			featureProgressiveUPnPV1,
			featureTransferCompletionV1,
			featureAuthenticatedSignalingV1,
			featureTransferRecoveryV1,
		},
	}
	if cfg.Loopback {
		if addr, ok := udpConn.LocalAddr().(*net.UDPAddr); ok {
			self.Local = net.JoinHostPort("127.0.0.1", strconv.Itoa(addr.Port))
		}
	}
	if cfg.Loopback {
		self.Public = self.Local
		reporter.Stage(StageSTUN, StageStateDone, "loopback")
	} else {
		ctxStun, cancelStun := context.WithTimeout(ctx, cfg.HandshakeTimeout)
		stunServers := cfg.stunServers()
		if len(stunServers) > 0 {
			reporter.Logf("stun/servers %s", strings.Join(stunServers, ", "))
		}
		reporter.Stage(StageSTUN, StageStateRunning, "probing reflexive address")
		pub, err := stun.DiscoverOnConn(ctxStun, udpConn, stunServers, 2*time.Second, 2)
		cancelStun()
		if err != nil {
			reporter.Stage(StageSTUN, StageStateError, err.Error())
			reporter.Logf("stun discovery failed: %v", err)
		} else {
			self.Public = pub.String()
			reporter.Stage(StageSTUN, StageStateDone, self.Public)
			reporter.Logf("public address %s", self.Public)
		}
		if self.Public == "" {
			self.Public = self.Local
		}
	}
	self.Candidates = buildCandidates(self, cfg.Loopback, "", cfg.relayCandidateAddr())
	reporter.Logf("candidates/self %s", formatCandidateList(self.Candidates))

	pairingCtx, cancelPairing := context.WithTimeout(ctx, cfg.HandshakeTimeout)
	peer, psk, err := completeRendezvousExchange(pairingCtx, cfg, self, reporter, mbox, code)
	cancelPairing()
	if err != nil {
		reporter.Stage(StageRendezvous, StageStateError, err.Error())
		finalErr = err
		return nil, err
	}
	if err := requirePeerTransferCompletion(peer); err != nil {
		reporter.Stage(StageRendezvous, StageStateError, err.Error())
		return nil, err
	}
	directCandidates, relayCand, err := selectPeerCandidates(self, peer, cfg.Loopback)
	if err != nil {
		reporter.Stage(StageRendezvous, StageStateError, err.Error())
		return nil, err
	}
	reporter.Logf("candidates/peer %s", formatCandidateList(peer.Candidates))
	if len(directCandidates) > 0 {
		first := directCandidates[0]
		extra := ""
		if len(directCandidates) > 1 {
			extra = fmt.Sprintf(" +%d candidates", len(directCandidates)-1)
		}
		reporter.Stage(StageRendezvous, StageStateDone, fmt.Sprintf("%s (%s)%s", first.Addr, first.Type, extra))
	} else if relayCand != nil {
		reporter.Stage(StageRendezvous, StageStateDone, fmt.Sprintf("%s (%s)", relayCand.Addr, relayCand.Type))
	} else {
		reporter.Stage(StageRendezvous, StageStateError, "no usable transport candidates")
		return nil, fmt.Errorf("no usable transport candidates")
	}
	reporter.Logf("paired with authenticated peer")

	initialCandidate := pickFallbackDirectCandidate(directCandidates)
	if relayCand != nil && len(directCandidates) == 0 {
		initialCandidate = *relayCand
	}
	stats.Candidate = initialCandidate.Type
	stats.Transport = transportLabelForCandidate(initialCandidate)
	pathSelection := prepareProgressivePath(
		ctx,
		cfg,
		mbox,
		reporter,
		udpConn,
		self,
		peer,
		directCandidates,
		relayCand,
		code,
		psk,
	)
	defer pathSelection.cleanup(reporter)
	peer = pathSelection.peer
	directCandidates = pathSelection.directCandidates
	relayCand = pathSelection.relayCandidate

	if iceSession := pathSelection.iceSession; iceSession != nil {
		sessionCleanup = iceSession.cleanup
		stats.Candidate = iceSession.candidate.Type
		stats.Transport = transportLabelForCandidate(iceSession.candidate)
		stats.DirectOutcome = "won"
		stats.DirectSummary = fmt.Sprintf("%s@%s=won", iceSession.candidate.Type, iceSession.candidate.Addr)
		reporter.Logf("direct race outcome=%s details=%s", stats.DirectOutcome, stats.DirectSummary)
		if iceSession.initiated {
			reporter.Logf("dialed QUIC peer via ICE %s", iceSession.candidate.Addr)
			reporter.Stage(StageQUIC, StageStateDone, iceSession.candidate.Addr)
		} else {
			reporter.Logf("accepted QUIC connection via ICE from %s", iceSession.conn.RemoteAddr())
			reporter.Stage(StageQUIC, StageStateDone, iceSession.conn.RemoteAddr().String())
		}

		return transferEstablishedQUICSession(
			ctx, cfg, reporter, iceSession.conn, iceSession.initiated,
			false, mbox, self, peer, code, psk, &stats,
		)
	}

	legacyPath, err := establishLegacyQUICPath(ctx, cfg, reporter, udpConn, directCandidates, relayCand, psk)
	if err != nil {
		return nil, err
	}
	defer legacyPath.cleanup()
	stats.Candidate = legacyPath.candidate.Type
	stats.Transport = transportLabelForCandidate(legacyPath.candidate)
	stats.DirectOutcome = legacyPath.directOutcome
	stats.DirectSummary = legacyPath.directSummary

	return transferEstablishedQUICSession(
		ctx, cfg, reporter, legacyPath.conn, legacyPath.initiated, true,
		mbox, self, peer, code, psk, &stats,
	)

}

// transferEstablishedQUICSession runs the shared authenticated Noise, file,
// integrity, and completion pipeline over a selected QUIC connection.
func transferEstablishedQUICSession(
	ctx context.Context,
	cfg Config,
	reporter Reporter,
	conn *quic.Conn,
	initiated bool,
	peerConfirmed bool,
	mbox mailbox,
	self rendezvous.SelfInfo,
	peer rendezvous.SelfInfo,
	code string,
	psk []byte,
	stats *transferStats,
) (*Result, error) {
	stopLease := startMailboxLease(ctx, mbox, self, mailboxLeaseInterval, reporter)
	defer stopLease()

	reporter.Stage(StageNoise, StageStateRunning, "noise handshake")
	var (
		sessionKey []byte
		sas        string
		err        error
	)
	if peerConfirmed {
		sessionKey, sas, err = runNoiseOverConfirmedQUIC(ctx, conn, initiated, psk, cfg.HandshakeTimeout)
	} else {
		sessionKey, sas, err = runNoiseOverQUIC(ctx, conn, initiated, psk, cfg.HandshakeTimeout)
	}
	if err != nil {
		if stats.Transport == "p2p" {
			stats.DirectOutcome = "noise-failed"
		}
		reporter.Stage(StageNoise, StageStateError, err.Error())
		return nil, err
	}
	reporter.Logf("noise handshake SAS %s", sas)
	reporter.Stage(StageNoise, StageStateDone, fmt.Sprintf("confirm SAS %s", sas))
	return transferWithRelayRecovery(ctx, cfg, reporter, conn, mbox, peer, code, sessionKey, stats)
}

// transferEncryptedFileSession transfers and verifies one file over an authenticated carrier.
func transferEncryptedFileSession(
	ctx context.Context,
	cfg Config,
	reporter Reporter,
	conn *quic.Conn,
	peer rendezvous.SelfInfo,
	code string,
	sessionKey []byte,
	stats *transferStats,
) (*Result, error) {
	res := &Result{
		Code:      code,
		Peer:      peer,
		Mode:      cfg.Mode,
		Transport: stats.Transport,
		Candidate: stats.Candidate,
	}
	var (
		transferDigest    []byte
		transferDoneLabel string
	)

	switch cfg.Mode {
	case "send":
		reporter.Stage(StageTransfer, StageStateRunning, "streaming file")
		sum, size, err := sendFileEncrypted(ctx, conn, cfg.FilePath, sessionKey, cfg.IdleTimeout, reporter)
		if err != nil {
			return nil, &fileTransferError{err: err}
		}
		res.FilePath = cfg.FilePath
		res.FileSize = size
		res.FileHash = hex.EncodeToString(sum)
		transferDigest = sum
		transferDoneLabel = "file sent"
		reporter.Logf("file stream sent; awaiting authenticated receipt")
	case "recv":
		reporter.Stage(StageTransfer, StageStateRunning, "receiving file")
		path, sum, size, err := receiveFile(ctx, conn, sessionKey, cfg.DownloadDir, cfg.IdleTimeout, reporter)
		if err != nil {
			return nil, &fileTransferError{err: err}
		}
		res.FilePath = path
		res.FileSize = size
		res.FileHash = hex.EncodeToString(sum)
		transferDigest = sum
		transferDoneLabel = path
		reporter.Logf("saved file to %s", path)
	}

	if err := finishTransferSession(ctx, cfg, peer, conn, code, sessionKey, transferDigest, res.FileSize, reporter); err != nil {
		return nil, err
	}
	reporter.Logf("transfer complete")
	reporter.Stage(StageTransfer, StageStateDone, transferDoneLabel)
	return res, nil
}

// startMailboxLease refreshes authenticated session state while file bytes are
// in flight so a healthy long transfer retains its final telemetry slot.
func startMailboxLease(
	ctx context.Context,
	mbox mailbox,
	self rendezvous.SelfInfo,
	interval time.Duration,
	reporter Reporter,
) func() {
	if mbox == nil || interval <= 0 {
		return func() {}
	}
	leaseCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-leaseCtx.Done():
				return
			case <-ticker.C:
				refreshCtx, cancelRefresh := context.WithTimeout(leaseCtx, mailboxLeaseRequestTO)
				err := mbox.StoreSelf(refreshCtx, self)
				cancelRefresh()
				if err != nil && leaseCtx.Err() == nil && reporter != nil {
					reporter.Logf("mailbox/lease refresh failed: %v", err)
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			wg.Wait()
		})
	}
}

// finalizeTransfer reports privacy-safe outcome telemetry before releasing transport resources.
func finalizeTransfer(
	mbox mailbox,
	stats transferStats,
	res *Result,
	finalErr error,
	started time.Time,
	cleanup func(),
	rep Reporter,
) {
	if mbox != nil {
		stats.Completed = finalErr == nil
		if finalErr != nil {
			stats.Error = reportedFailureCategory(finalErr)
		}
		stats.DurationMillis = time.Since(started).Milliseconds()
		if res != nil {
			stats.Bytes = res.FileSize
		}

		statsCtx, cancel := context.WithTimeout(context.Background(), statsReportTimeout)
		err := mbox.ReportStats(statsCtx, stats)
		cancel()
		if err != nil {
			if rep != nil {
				rep.Logf("report stats failed: %v", err)
			}
		} else if rep != nil {
			rep.Logf(
				"session/stats completed=%t transport=%s candidate=%s",
				stats.Completed,
				stats.Transport,
				stats.Candidate,
			)
		}
	}
	if cleanup != nil {
		cleanup()
	}
}

// withDefaults returns a copy of cfg with an unset relay or timeouts replaced
// by the built-in defaults.
func (cfg Config) withDefaults() Config {
	if cfg.RelayAddr == "" {
		cfg.RelayAddr = defaultRelay
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultHandshakeTO
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultTransferIdleTO
	}
	return cfg
}

// sessionTTL is how long the mailbox should retain this session: the longer
// of the handshake and idle timeouts plus a minute of slack, so the record
// outlives every phase that may still read or report to it.
func (cfg Config) sessionTTL() time.Duration {
	ttl := cfg.HandshakeTimeout
	if cfg.IdleTimeout > ttl {
		ttl = cfg.IdleTimeout
	}
	if ttl <= 0 {
		ttl = defaultTransferIdleTO
	}
	return ttl + time.Minute
}

// validate rejects an unknown mode and, for senders, anything other than a
// readable regular file or folder so failures surface before a code is claimed.
func (cfg Config) validate() error {
	if cfg.Mode != "send" && cfg.Mode != "recv" {
		return fmt.Errorf("mode must be send or recv")
	}
	if cfg.Mode == "send" {
		if cfg.FilePath == "" {
			return fmt.Errorf("send mode requires a file path")
		}
		info, err := os.Stat(cfg.FilePath)
		if err != nil {
			return fmt.Errorf("cannot access %q: %w", cfg.FilePath, err)
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("cannot send %q because it is not a regular file or folder", cfg.FilePath)
		}
	}
	return nil
}

// stunServers returns a shuffled copy of the configured (or built-in) STUN
// list. Shuffling spreads load across public servers and avoids every client
// stalling on the same unreachable first entry.
func (cfg Config) stunServers() []string {
	list := cfg.STUNServers
	if len(list) == 0 {
		list = append([]string{}, stun.StunServers...)
	} else {
		list = append([]string{}, cfg.STUNServers...)
	}
	src := mrand.NewSource(time.Now().UnixNano())
	r := mrand.New(src) // #nosec G404 -- shuffling public STUN endpoints is not security-sensitive.
	r.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	return list
}

// turnServers returns the configured TURN URIs with blanks removed. There is
// no implicit default because TURN needs credentials.
func (cfg Config) turnServers() []string {
	list := cfg.TURNServers
	if len(list) == 0 {
		list = DefaultTURNServers(cfg.RelayAddr)
	}
	if len(list) == 0 {
		return nil
	}
	// Keep ordering stable so admins can prioritize TURN pools explicitly.
	out := make([]string, 0, len(list))
	for _, v := range list {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		out = append(out, v)
	}
	return out
}

// DefaultRelay returns the compiled-in HTTPS mailbox endpoint.
func DefaultRelay() string {
	return defaultRelay
}

// DefaultTURNServers returns no implicit TURN server. TURN requires credentials,
// which cannot be derived safely from the rendezvous address.
func DefaultTURNServers(_ string) []string {
	return nil
}

// relayCandidateAddr derives the custom relay's host:port from RelayAddr. A
// URL contributes its hostname, using defaultRelayUDPPort when it carries no
// port; a bare host or host:port is used as is.
func (cfg Config) relayCandidateAddr() string {
	if cfg.RelayAddr == "" {
		return ""
	}
	u, err := url.Parse(cfg.RelayAddr)
	if err == nil && u.Host != "" {
		host := u.Hostname()
		port := u.Port()
		if port == "" {
			port = strconv.Itoa(defaultRelayUDPPort)
		}
		return net.JoinHostPort(host, port)
	}
	// Non-URL input; if it already carries a port, trust it.
	if _, _, err := net.SplitHostPort(cfg.RelayAddr); err == nil {
		return cfg.RelayAddr
	}
	return net.JoinHostPort(cfg.RelayAddr, strconv.Itoa(defaultRelayUDPPort))
}

// completeRendezvousExchange publishes candidates, runs PAKE, and waits for the peer after code assignment.
func completeRendezvousExchange(
	ctx context.Context,
	cfg Config,
	me rendezvous.SelfInfo,
	rep Reporter,
	mb mailbox,
	assigned string,
) (peer rendezvous.SelfInfo, psk []byte, err error) {
	if err := mb.StoreSelf(ctx, me); err != nil {
		return peer, nil, friendlyRendezvousErr(err)
	}

	psk, err = runPAKEOverMailbox(ctx, mb, cfg.Mode, assigned, "send", "recv")
	if err != nil {
		return peer, nil, friendlyRendezvousErr(err)
	}

	peerInfo, err := mb.WaitPeer(ctx)
	if err != nil {
		return peer, nil, friendlyRendezvousErr(err)
	}
	if err := authenticatePeerSnapshot(ctx, mb, assigned, cfg.Mode, psk, me, *peerInfo); err != nil {
		return peer, nil, friendlyRendezvousErr(err)
	}
	if rep != nil {
		rep.Logf("rendezvous peer metadata authenticated")
	}
	return *peerInfo, psk, nil
}

// runPAKEOverMailbox executes CPace over mailbox messages to derive a shared key.
func runPAKEOverMailbox(ctx context.Context, mb mailbox, role, code, idA, idB string) ([]byte, error) {
	ci := cpace.NewContextInfo(idA, idB, []byte("wormzy-pake-v3"))
	if role == "send" {
		msgA, st, err := cpace.Start(code, ci)
		if err != nil {
			return nil, err
		}
		if err := mb.Send(ctx, "pake1", msgA); err != nil {
			return nil, friendlyRendezvousErr(err)
		}
		m, err := mb.Receive(ctx)
		if err != nil {
			return nil, friendlyRendezvousErr(err)
		}
		if m.Type != "pake1" {
			return nil, fmt.Errorf("expected pake1, got %s", m.Type)
		}
		var msgB []byte
		if err := json.Unmarshal(m.Body, &msgB); err != nil {
			return nil, err
		}
		keyA, err := st.Finish(msgB)
		if err != nil {
			return nil, err
		}
		if err := mb.Send(ctx, "pake2", []byte{}); err != nil {
			return nil, err
		}
		return keyA, nil
	}

	m, err := mb.Receive(ctx)
	if err != nil {
		return nil, err
	}
	if m.Type != "pake1" {
		return nil, fmt.Errorf("expected pake1, got %s", m.Type)
	}
	var msgA []byte
	if err := json.Unmarshal(m.Body, &msgA); err != nil {
		return nil, err
	}
	msgB, keyB, err := cpace.Exchange(code, ci, msgA)
	if err != nil {
		return nil, err
	}
	if err := mb.Send(ctx, "pake1", msgB); err != nil {
		return nil, friendlyRendezvousErr(err)
	}
	resp, err := mb.Receive(ctx)
	if err != nil {
		return nil, friendlyRendezvousErr(err)
	}
	if resp.Type != "pake2" {
		return nil, fmt.Errorf("expected pake2, got %s", resp.Type)
	}
	return keyB, nil
}

// friendlyRendezvousErr turns pairing failures into guidance a person can
// act on; other errors pass through unchanged.
func friendlyRendezvousErr(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, errSenderMissing):
		return fmt.Errorf("code not found (did the sender start a fresh session?)")
	case errors.Is(err, errSessionNotFound):
		return fmt.Errorf("code not found or expired; ask the sender for a new code")
	case errors.Is(err, errNameplateInUse):
		return fmt.Errorf("someone already joined with this code; if that wasn't you, the sender should cancel and send again with a new code")
	case errors.Is(err, errCodeMismatch):
		return fmt.Errorf("the codes don't match (check for a typo, or someone else may have tried this code); start over with a new code: %w", err)
	case errors.Is(err, errMailboxProtocolMismatch):
		return fmt.Errorf("the mailbox server runs a different Wormzy version; upgrade the server or check --relay: %w", err)
	default:
		return err
	}
}

// confirmPeerPSK performs replay-resistant mutual proof of the PAKE key before
// either side begins the Noise handshake or opens a file stream.
//
//	initiator -> responder: preface
//	responder -> initiator: challenge (32 random bytes)
//	initiator -> responder: nonce || MAC("initiator", challenge, nonce)
//	responder -> initiator: MAC("responder", challenge, nonce)
//
// Each side contributes fresh randomness, so a proof recorded from another
// connection never verifies, and the role labels stop a proof from being
// reflected back to its sender.
func confirmPeerPSK(stream io.ReadWriter, initiator bool, psk []byte, random io.Reader) error {
	if len(psk) != sha256.Size {
		return fmt.Errorf("%w: invalid key", errPeerKeyConfirmation)
	}
	if random == nil {
		random = crand.Reader
	}

	challenge := make([]byte, peerConfirmationNonceSize)
	initiatorNonce := make([]byte, peerConfirmationNonceSize)
	if initiator {
		if err := writeAll(stream, []byte(peerConfirmationPreface)); err != nil {
			return fmt.Errorf("write peer confirmation preface: %w", err)
		}
		if _, err := io.ReadFull(stream, challenge); err != nil {
			return fmt.Errorf("read peer confirmation challenge: %w", err)
		}
		if _, err := io.ReadFull(random, initiatorNonce); err != nil {
			return fmt.Errorf("generate peer confirmation nonce: %w", err)
		}
		proof := peerConfirmationMAC(psk, "initiator", challenge, initiatorNonce)
		if err := writeAll(stream, append(initiatorNonce, proof...)); err != nil {
			return fmt.Errorf("write peer confirmation proof: %w", err)
		}
		response := make([]byte, sha256.Size)
		if _, err := io.ReadFull(stream, response); err != nil {
			return fmt.Errorf("read peer confirmation response: %w", err)
		}
		want := peerConfirmationMAC(psk, "responder", challenge, initiatorNonce)
		if !hmac.Equal(response, want) {
			return errPeerKeyConfirmation
		}
		return nil
	}

	preface := make([]byte, len(peerConfirmationPreface))
	if _, err := io.ReadFull(stream, preface); err != nil {
		return fmt.Errorf("read peer confirmation preface: %w", err)
	}
	if !hmac.Equal(preface, []byte(peerConfirmationPreface)) {
		return fmt.Errorf("%w: protocol preface", errPeerKeyConfirmation)
	}
	if _, err := io.ReadFull(random, challenge); err != nil {
		return fmt.Errorf("generate peer confirmation challenge: %w", err)
	}
	if err := writeAll(stream, challenge); err != nil {
		return fmt.Errorf("write peer confirmation challenge: %w", err)
	}
	proofFrame := make([]byte, peerConfirmationNonceSize+sha256.Size)
	if _, err := io.ReadFull(stream, proofFrame); err != nil {
		return fmt.Errorf("read peer confirmation proof: %w", err)
	}
	copy(initiatorNonce, proofFrame[:peerConfirmationNonceSize])
	want := peerConfirmationMAC(psk, "initiator", challenge, initiatorNonce)
	if !hmac.Equal(proofFrame[peerConfirmationNonceSize:], want) {
		return errPeerKeyConfirmation
	}
	response := peerConfirmationMAC(psk, "responder", challenge, initiatorNonce)
	if err := writeAll(stream, response); err != nil {
		return fmt.Errorf("write peer confirmation response: %w", err)
	}
	return nil
}

// peerConfirmationMAC computes one length-delimited proof for the pre-Noise
// PAKE key-confirmation exchange.
func peerConfirmationMAC(psk []byte, role string, fields ...[]byte) []byte {
	mac := hmac.New(sha256.New, psk)
	allFields := make([][]byte, 0, len(fields)+2)
	allFields = append(allFields, []byte("wormzy-quic-peer-confirmation-v3"), []byte(role))
	allFields = append(allFields, fields...)
	var length [4]byte
	for _, field := range allFields {
		binary.BigEndian.PutUint32(length[:], uint32(len(field))) // #nosec G115 -- bounded protocol fields.
		_, _ = mac.Write(length[:])
		_, _ = mac.Write(field)
	}
	return mac.Sum(nil)
}

// peerConfirmationTimeout bounds how long an unauthenticated QUIC path can occupy a race worker.
func peerConfirmationTimeout(handshakeTimeout time.Duration) time.Duration {
	return boundedDuration(handshakeTimeout/10, 2*time.Second, 5*time.Second)
}

// confirmQUICPeer proves PAKE-key possession before a candidate may win a connection race.
func confirmQUICPeer(ctx context.Context, conn *quic.Conn, initiator bool, psk []byte) error {
	var stream *quic.Stream
	var err error
	if initiator {
		stream, err = conn.OpenStreamSync(ctx)
	} else {
		stream, err = conn.AcceptStream(ctx)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", errPeerKeyConfirmation, err)
	}
	defer stream.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := stream.SetDeadline(deadline); err != nil {
			return fmt.Errorf("%w: %v", errPeerKeyConfirmation, err)
		}
	}
	stopCancel := context.AfterFunc(ctx, func() {
		stream.CancelRead(0)
		stream.CancelWrite(0)
	})
	defer stopCancel()
	if err := confirmPeerPSK(stream, initiator, psk, crand.Reader); err != nil {
		return fmt.Errorf("%w: %v", errPeerKeyConfirmation, err)
	}
	return nil
}

// localEndpoint reports conn's address as a dialable host:port. A socket
// bound to the wildcard address is given the machine's primary IPv4 instead,
// since 0.0.0.0 is useless to a peer.
func localEndpoint(conn *net.UDPConn) string {
	if conn == nil {
		return ""
	}
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return conn.LocalAddr().String()
	}
	ip := addr.IP
	if ip == nil || ip.IsUnspecified() {
		if guess := pickLocalIPv4(); guess != nil {
			ip = guess
		}
	}
	if ip == nil || ip.IsUnspecified() {
		return addr.String()
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(addr.Port))
}

// pickLocalIPv4 returns the first IPv4 on an up, non-loopback interface. If
// none is found it asks the kernel which source address routes to a public
// IP; dialing UDP only selects a route and sends no packets.
func pickLocalIPv4() net.IP {
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				var ip net.IP
				switch v := addr.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip = ip.To4(); ip != nil {
					return ip
				}
			}
		}
	}
	conn, err := net.Dial("udp4", "8.8.8.8:80")
	if err != nil {
		return nil
	}
	defer conn.Close()
	udp, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil
	}
	return udp.IP.To4()
}

// ensureFreeSpace checks that the target directory has at least the required bytes.
func ensureFreeSpace(dir string, needed uint64) error {
	avail, err := diskFreeBytes(dir)
	if err != nil {
		return fmt.Errorf("checking disk space: %w", err)
	}
	if avail < needed {
		return fmt.Errorf("insufficient disk space in %q (need %s, have %s)", dir, formatBytes(clampInt64(needed)), formatBytes(clampInt64(avail)))
	}
	return nil
}

// transportLabelForCandidate maps a candidate to the "relay" or "p2p" label
// used in results and telemetry.
func transportLabelForCandidate(cand rendezvous.Candidate) string {
	if strings.Contains(strings.ToLower(cand.Type), "relay") {
		return "relay"
	}
	return "p2p"
}

// classifyDialError buckets a direct-dial outcome into a short telemetry
// status: "won", "quic-timeout", or "no-response".
func classifyDialError(err error) string {
	if err == nil {
		return "won"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "quic-timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "no-response"
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "timeout") {
		return "quic-timeout"
	}
	return "no-response"
}

// summarizeDirectRace renders per-candidate race outcomes as sorted
// key=value pairs so log lines and telemetry are deterministic.
func summarizeDirectRace(status map[string]string) string {
	if len(status) == 0 {
		return ""
	}
	keys := make([]string, 0, len(status))
	for key := range status {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+status[key])
	}
	return strings.Join(parts, ",")
}

// formatCandidateList renders candidates as type/proto@addr(p=priority) for
// diagnostics, or "-" when empty.
func formatCandidateList(cands []rendezvous.Candidate) string {
	if len(cands) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(cands))
	for _, cand := range cands {
		typ := cand.Type
		if typ == "" {
			typ = "unknown"
		}
		proto := cand.Proto
		if proto == "" {
			proto = "udp"
		}
		parts = append(parts, fmt.Sprintf("%s/%s@%s(p=%d)", typ, proto, cand.Addr, cand.Priority))
	}
	return strings.Join(parts, ", ")
}

// formatDirectTargets renders resolved direct targets as type@addr for
// diagnostics, or "-" when none are usable.
func formatDirectTargets(targets []directTarget) string {
	if len(targets) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(targets))
	for _, target := range targets {
		if target.addr == nil {
			continue
		}
		typ := target.cand.Type
		if typ == "" {
			typ = "unknown"
		}
		parts = append(parts, fmt.Sprintf("%s@%s", typ, target.addr.String()))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ", ")
}

// punchLoop sends small UDP datagrams from conn to every distinct peer
// address every 150ms until stop closes or ctx ends. The outbound packets
// open (and keep open) NAT bindings so the peer's QUIC packets can get in.
// The payload carries no secrets; QUIC on the same socket ignores it.
func punchLoop(ctx context.Context, conn *net.UDPConn, peers []*net.UDPAddr, stop <-chan struct{}, rep Reporter) {
	if conn == nil || len(peers) == 0 {
		return
	}
	interval := 150 * time.Millisecond
	ticker := time.NewTicker(interval)
	heartbeat := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	defer heartbeat.Stop()

	targets := make([]*net.UDPAddr, 0, len(peers))
	seen := make(map[string]struct{}, len(peers))
	for _, peer := range peers {
		if peer == nil {
			continue
		}
		key := peer.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		targets = append(targets, peer)
	}
	if len(targets) == 0 {
		return
	}

	started := time.Now()
	if rep != nil {
		var peerList []string
		for _, target := range targets {
			peerList = append(peerList, target.String())
		}
		rep.Logf("punch/start local=%s targets=[%s] interval=%s", conn.LocalAddr(), strings.Join(peerList, ","), interval)
	}

	var rounds int64
	var sent int64
	var errs int64
	msg := []byte("punch")
	sendRound := func() {
		rounds++
		for _, peer := range targets {
			if _, err := conn.WriteToUDP(msg, peer); err != nil {
				errs++
				continue
			}
			sent++
		}
	}

	// Send one immediate round before the first ticker edge.
	sendRound()
	for {
		select {
		case <-stop:
			if rep != nil {
				rep.Logf(
					"punch/stop reason=quic-up rounds=%d packets=%d errs=%d elapsed=%s",
					rounds,
					sent,
					errs,
					time.Since(started).Round(100*time.Millisecond),
				)
			}
			return
		case <-ctx.Done():
			if rep != nil {
				rep.Logf(
					"punch/stop reason=%v rounds=%d packets=%d errs=%d elapsed=%s",
					ctx.Err(),
					rounds,
					sent,
					errs,
					time.Since(started).Round(100*time.Millisecond),
				)
			}
			return
		case <-ticker.C:
			sendRound()
		case <-heartbeat.C:
			if rep != nil {
				rep.Logf("punch/heartbeat rounds=%d packets=%d errs=%d", rounds, sent, errs)
			}
		}
	}
}

// reportTransferProgress emits a transfer stage update only when the whole
// percentage changes, keeping UI traffic bounded for large files.
func reportTransferProgress(rep Reporter, verb string, current, total int64, lastPct *int) {
	if rep == nil || total <= 0 {
		return
	}
	pct := int((current * 100) / total)
	if pct > 100 {
		pct = 100
	}
	if lastPct != nil && pct == *lastPct {
		return
	}
	detail := fmt.Sprintf("%s %s/%s (%d%%)", verb, formatBytes(current), formatBytes(total), pct)
	rep.Stage(StageTransfer, StageStateRunning, detail)
	if lastPct != nil {
		*lastPct = pct
	}
}

// formatBytes renders n using binary (KiB, MiB, ...) units.
func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// clampInt64 converts v to int64, saturating at math.MaxInt64.
func clampInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}
