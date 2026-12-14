// Package rendezvous defines the peer metadata exchanged during pairing
// (SelfInfo, Candidate) and the pairing-code format: generation, validation,
// and redaction. It also contains Server, the original line-delimited JSON
// TCP rendezvous used by cmd/rendezvous; current clients pair through the
// HTTP mailbox in internal/transport instead.
package rendezvous

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	roleSend = "send"
	roleRecv = "recv"

	msgHello = "hello"
	msgSelf  = "self"
	msgCode  = "code"
	msgPeer  = "peer"
	msgErr   = "err"
	msgPAKE1 = "pake1"
	msgPAKE2 = "pake2"
)

// Server implements the rendezvous relay responsible for pairing senders and
// receivers, forwarding PAKE payloads, and ultimately swapping peer metadata.
// Peers are grouped into buckets by pairing code; each connection speaks one
// JSON message per line: hello, then self, then PAKE messages.
type Server struct {
	Addr          string
	TLSCertFile   string
	TLSKeyFile    string
	Logger        *slog.Logger
	CodeGenerator func() string

	mu      sync.Mutex
	buckets map[string]*waiting
}

// waiting is the bucket for one pairing code: at most one sender and one
// receiver connection, plus the metadata each has published.
type waiting struct {
	mu       sync.RWMutex
	sendConn net.Conn
	sendInfo *SelfInfo
	recvConn net.Conn
	recvInfo *SelfInfo
}

// Hello is the initial message a client must send to the rendezvous server.
type Hello struct {
	Role string `json:"role"`
	Code string `json:"code"`
}

// Candidate is one UDP address a peer can be reached at. Type is the
// discovery source (for example "reflexive", "local", "upnp", or "relay").
// Higher Priority is preferred.
type Candidate struct {
	Type     string `json:"type"`
	Proto    string `json:"proto"`
	Addr     string `json:"addr"`
	Priority int    `json:"priority"`
}

// SelfInfo carries the addresses a peer is willing to advertise. Public is
// the STUN-reflexive address, Local the LAN address, and Features lists
// protocol capabilities the peer supports, so both sides can negotiate
// optional behavior.
type SelfInfo struct {
	Public     string      `json:"public"`
	Local      string      `json:"local"`
	Candidates []Candidate `json:"candidates,omitempty"`
	Features   []string    `json:"features,omitempty"`
}

// message is the line-delimited JSON envelope used on the TCP protocol.
type message struct {
	Type string          `json:"type"`
	Body json.RawMessage `json:"body,omitempty"`
}

// ListenAndServe starts the rendezvous server and blocks until ctx is done or
// a fatal listener error occurs.
func (s *Server) ListenAndServe(ctx context.Context) error {
	addr := s.Addr
	if addr == "" {
		addr = ":9999"
	}

	base, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	ln := base
	if s.TLSCertFile != "" || s.TLSKeyFile != "" {
		if s.TLSCertFile == "" || s.TLSKeyFile == "" {
			_ = base.Close()
			return errors.New("both tlscert and tlskey are required for TLS")
		}
		cert, err := tls.LoadX509KeyPair(s.TLSCertFile, s.TLSKeyFile)
		if err != nil {
			_ = base.Close()
			return err
		}
		ln = tls.NewListener(base, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"wormzy-rendezvous-1"},
			Certificates: []tls.Certificate{cert},
		})
		s.log().Info("rendezvous listening (TLS)", "addr", addr)
	} else {
		s.log().Info("rendezvous listening (plaintext)", "addr", addr)
	}

	errCh := make(chan error, 1)
	go func() {
		<-ctx.Done()
		errCh <- ln.Close()
	}()

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case closeErr := <-errCh:
				wg.Wait()
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return closeErr
			default:
				// If the context is done we should stop, otherwise keep accepting.
				if ctx.Err() != nil {
					wg.Wait()
					return ctx.Err()
				}
				s.log().Warn("accept error", "err", err)
				continue
			}
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			s.handleConn(ctx, c)
		}(conn)
	}
}

// handleConn reads the client's hello and dispatches by role.
func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	if ctx.Err() != nil {
		return
	}

	reader := bufio.NewReader(conn)
	msg, err := readMsg(reader)
	if err != nil {
		return
	}

	if msg.Type != msgHello {
		writeErr(conn, "expected hello")
		return
	}

	var hello Hello
	if err := json.Unmarshal(msg.Body, &hello); err != nil {
		writeErr(conn, "invalid hello")
		return
	}

	switch hello.Role {
	case roleSend:
		s.handlePeer(ctx, conn, reader, hello.Code, true)
	case roleRecv:
		s.handlePeer(ctx, conn, reader, hello.Code, false)
	default:
		writeErr(conn, "invalid role")
	}
}

// handlePeer claims a role in the code's bucket (generating a code for a
// sender that sent none), echoes the code, stores the peer's self info, and
// then forwards PAKE messages.
func (s *Server) handlePeer(ctx context.Context, conn net.Conn, reader *bufio.Reader, code string, isSender bool) {
	if isSender && code == "" {
		var err error
		code, err = s.generateCode()
		if err != nil {
			s.log().Error("generate pairing code", "err", err)
			writeErr(conn, "pairing code generation unavailable")
			return
		}
	}

	if !isSender && code == "" {
		writeErr(conn, "missing code")
		return
	}

	w := s.bucket(code)
	var assignErr error
	if isSender {
		assignErr = w.setSender(conn)
	} else {
		assignErr = w.setReceiver(conn)
	}
	if assignErr != nil {
		writeErr(conn, assignErr.Error())
		return
	}

	if err := writeMsg(conn, msgCode, map[string]string{"code": code}); err != nil {
		return
	}

	info, err := expectSelf(reader)
	if err != nil {
		writeErr(conn, "expected self info")
		return
	}
	if isSender {
		w.setSenderInfo(info)
	} else {
		w.setReceiverInfo(info)
	}

	s.relayPAKE(code, w, conn, reader)
}

// relayPAKE forwards pake1/pake2 messages to the other peer, polling until
// that peer connects. The server only copies the opaque PAKE messages. After
// pake2 is forwarded it swaps metadata via tryPair.
func (s *Server) relayPAKE(code string, bucket *waiting, conn net.Conn, reader *bufio.Reader) {
	for {
		msg, err := readMsg(reader)
		if err != nil {
			return
		}
		switch msg.Type {
		case msgPAKE1, msgPAKE2:
			other := bucket.otherConn(conn)
			for other == nil {
				if bucket.isClosed() {
					return
				}
				time.Sleep(25 * time.Millisecond)
				other = bucket.otherConn(conn)
			}
			if err := writeRaw(other, msg.Type, msg.Body); err != nil {
				s.log().Debug("forward PAKE payload", "err", err)
				return
			}
			if msg.Type == msgPAKE2 {
				s.tryPair(code, bucket)
				return
			}
		default:
			writeErr(conn, fmt.Sprintf("unexpected message %s", msg.Type))
			return
		}
	}
}

// tryPair sends each peer the other's self info once both are present, then
// retires the bucket and closes both connections.
func (s *Server) tryPair(code string, bucket *waiting) {
	sendConn, sendInfo, recvConn, recvInfo, ok := bucket.snapshot()
	if !ok {
		return
	}

	if err := writeMsg(sendConn, msgPeer, recvInfo); err != nil {
		s.log().Debug("sending peer info to sender failed", "err", err)
	}
	if err := writeMsg(recvConn, msgPeer, sendInfo); err != nil {
		s.log().Debug("sending peer info to receiver failed", "err", err)
	}

	s.mu.Lock()
	delete(s.buckets, code)
	s.mu.Unlock()

	_ = sendConn.Close()
	_ = recvConn.Close()
	bucket.clear()
}

// bucket returns the waiting entry for code, creating it on first use.
func (s *Server) bucket(code string) *waiting {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.buckets == nil {
		s.buckets = make(map[string]*waiting)
	}
	w, ok := s.buckets[code]
	if !ok {
		w = &waiting{}
		s.buckets[code] = w
	}
	return w
}

// generateCode returns a server-provided code when configured or a secure default.
func (s *Server) generateCode() (string, error) {
	if s.CodeGenerator != nil {
		return s.CodeGenerator(), nil
	}
	return GenerateCode()
}

// log returns the configured logger or slog.Default.
func (s *Server) log() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

// expectSelf reads the next message and requires it to be self info.
func expectSelf(r *bufio.Reader) (*SelfInfo, error) {
	msg, err := readMsg(r)
	if err != nil {
		return nil, err
	}
	if msg.Type != msgSelf {
		return nil, fmt.Errorf("expected self info, got %s", msg.Type)
	}
	var info SelfInfo
	if err := json.Unmarshal(msg.Body, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// readMsg reads one newline-terminated JSON envelope.
func readMsg(r *bufio.Reader) (message, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return message{}, err
	}
	line = strings.TrimSpace(line)
	var msg message
	return msg, json.Unmarshal([]byte(line), &msg)
}

// writeMsg JSON-encodes body and writes it as a typ envelope.
func writeMsg(w io.Writer, typ string, body any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return writeRaw(w, typ, payload)
}

// writeRaw writes an envelope around an already-encoded body.
func writeRaw(w io.Writer, typ string, raw json.RawMessage) error {
	env := message{Type: typ, Body: raw}
	b, err := json.Marshal(env)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

// writeErr sends an err envelope; write failures are ignored because the
// connection is about to close.
func writeErr(w io.Writer, msg string) {
	_ = writeMsg(w, msgErr, map[string]string{"error": msg})
}

// setSender claims the sender slot, failing if it is already taken.
func (w *waiting) setSender(conn net.Conn) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.sendConn != nil {
		return errors.New("code already used by sender")
	}
	w.sendConn = conn
	return nil
}

// setReceiver claims the receiver slot, failing if it is already taken.
func (w *waiting) setReceiver(conn net.Conn) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.recvConn != nil {
		return errors.New("receiver already connected")
	}
	w.recvConn = conn
	return nil
}

// setSenderInfo records the sender's published metadata.
func (w *waiting) setSenderInfo(info *SelfInfo) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sendInfo = info
}

// setReceiverInfo records the receiver's published metadata.
func (w *waiting) setReceiverInfo(info *SelfInfo) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.recvInfo = info
}

// otherConn returns the opposite peer's connection, or nil if it has not
// connected or conn is not part of this bucket.
func (w *waiting) otherConn(conn net.Conn) net.Conn {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if conn == w.sendConn {
		return w.recvConn
	}
	if conn == w.recvConn {
		return w.sendConn
	}
	return nil
}

// isClosed reports whether the bucket has been cleared by tryPair.
func (w *waiting) isClosed() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.sendConn == nil && w.recvConn == nil
}

// clear drops all connections and metadata after pairing.
func (w *waiting) clear() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sendConn = nil
	w.recvConn = nil
	w.sendInfo = nil
	w.recvInfo = nil
}

// snapshot returns both peers' connections and metadata, with ok false
// until all four are present.
func (w *waiting) snapshot() (net.Conn, *SelfInfo, net.Conn, *SelfInfo, bool) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.sendConn == nil || w.recvConn == nil || w.sendInfo == nil || w.recvInfo == nil {
		return nil, nil, nil, nil, false
	}

	return w.sendConn, w.sendInfo, w.recvConn, w.recvInfo, true
}
