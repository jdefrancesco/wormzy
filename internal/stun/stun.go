// Package stun discovers this host's public (server-reflexive) UDP address
// with STUN Binding requests (RFC 5389). Discovery is best effort: callers
// treat a failure as "no reflexive candidate" rather than a fatal error.
package stun

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	stun "github.com/pion/stun/v3"
)

// StunServers is the default list of public STUN servers, as host:port.
var StunServers = []string{
	"stun.l.google.com:19302",
	"stun.l.google.com:5359",
	"stun1.l.google.com:19302",
	"stun2.l.google.com:19302",
	"stun3.l.google.com:19302",
	"stun.sipgate.net:3478",
	"stun.ekiga.net:3478",
	"stun.cloudflare.com:3478",
	"stun4.l.google.com:19302",
}

// Stun holds the result of a standalone discovery run (see NewStun). The
// transfer path uses DiscoverOnConn instead, so the mapping it learns belongs
// to the socket that will carry traffic.
type Stun struct {
	// Conn is not used by NewStun, which probes each server from its own
	// ephemeral socket.
	Conn *net.UDPConn
	// IpV4Addr is the public IPv4 address discovered via STUN.
	IpV4Addr *net.UDPAddr
	// Servers holds candidate STUN server addresses (host:port).
	Servers []string
	// RTO is the retransmission timeout applied per request.
	RTO time.Duration
	// MaxRetrans controls the number of retransmissions after the initial send.
	MaxRetrans uint
}

// NewStun probes the default servers concurrently and records the first
// mapped address in IpV4Addr. Failure is only logged; IpV4Addr stays nil.
// Each probe uses its own ephemeral socket, so the address it finds is that
// socket's NAT mapping and is only useful as a diagnostic.
func NewStun() *Stun {
	s := &Stun{
		Servers:    StunServers,
		RTO:        4 * time.Second,
		MaxRetrans: 5,
	}

	if err := s.discoverIPv4(); err != nil {
		// discovery is best-effort; report but continue
		slog.Warn("STUN discovery error", "err", err)
	}
	return s
}

// discoverIPv4 races one probe per server and keeps the first success,
// cancelling the rest.
func (s *Stun) discoverIPv4() error {
	servers := s.Servers
	if len(servers) == 0 {
		servers = StunServers
	}

	type res struct {
		addr *net.UDPAddr
		err  error
	}

	ch := make(chan res, len(servers))

	// Launch one probe per server using its own ephemeral socket to avoid
	// concurrent reads on a shared Conn.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for _, srv := range servers {
		server := srv
		go func() {
			addr, err := probeServer(ctx, server, s.RTO, s.MaxRetrans)
			ch <- res{addr: addr, err: err}
		}()
	}

	var firstErr error
	for i := 0; i < len(servers); i++ {
		r := <-ch
		if r.err != nil {
			slog.Debug("STUN probe error", "err", r.err)
			if firstErr == nil {
				firstErr = r.err
			}
			continue
		}
		if r.addr != nil {
			s.IpV4Addr = r.addr
			// stop other probes
			cancel()
			return nil
		}
	}

	if firstErr != nil {
		return firstErr
	}
	return fmt.Errorf("no STUN response")
}

// probeServer performs a STUN Binding Request to the given server using a
// temporary UDP socket and returns the discovered public UDP address.
func probeServer(ctx context.Context, server string, rto time.Duration, maxRetrans uint) (*net.UDPAddr, error) {
	const maxSupportedRetransmissions = 32
	if maxRetrans > maxSupportedRetransmissions {
		return nil, fmt.Errorf("STUN retransmissions exceed limit of %d", maxSupportedRetransmissions)
	}
	if rto <= 0 {
		return nil, errors.New("STUN retransmission timeout must be positive")
	}
	attempts := time.Duration(maxRetrans + 1) // #nosec G115 -- maxRetrans is capped above.
	if rto > time.Duration(1<<63-1)/attempts {
		return nil, errors.New("STUN retry window exceeds duration limit")
	}
	srv, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return nil, err
	}

	// bind to an ephemeral local UDP port
	laddr := &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	conn, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest, stun.Fingerprint)
	if _, werr := conn.WriteToUDP(req.Raw, srv); werr != nil {
		return nil, werr
	}

	dead := time.Now().Add(attempts * rto)
	buf := make([]byte, 1500)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(rto))
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				// check if caller cancelled
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				default:
				}
				if time.Now().After(dead) {
					return nil, fmt.Errorf("no STUN from %s", server)
				}
				if _, werr := conn.WriteToUDP(req.Raw, srv); werr != nil {
					return nil, werr
				}
				continue
			}
			return nil, err
		}
		if !from.IP.Equal(srv.IP) || from.Port != srv.Port {
			continue
		}
		var m stun.Message
		m.Raw = buf[:n]
		if err := m.Decode(); err != nil || m.Type != stun.BindingSuccess {
			continue
		}
		var xor stun.XORMappedAddress
		if err := xor.GetFrom(&m); err == nil {
			return &net.UDPAddr{IP: xor.IP, Port: xor.Port}, nil
		}
		var ma stun.MappedAddress
		if err := ma.GetFrom(&m); err == nil {
			return &net.UDPAddr{IP: ma.IP, Port: ma.Port}, nil
		}
	}
}

// DiscoverOnConn sends STUN binding requests for the provided UDP socket using
// the given server list. It returns the first mapped address discovered.
func DiscoverOnConn(ctx context.Context, conn *net.UDPConn, servers []string, rto time.Duration, maxRetrans uint) (*net.UDPAddr, error) {
	if conn == nil {
		return nil, fmt.Errorf("nil UDP conn")
	}
	if len(servers) == 0 {
		servers = StunServers
	}
	if rto <= 0 {
		rto = 2 * time.Second
	}
	var firstErr error
	for _, server := range servers {
		addr, err := probeWithConn(ctx, conn, server, rto, maxRetrans)
		if err == nil && addr != nil {
			return addr, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("no STUN response")
	}
	return nil, firstErr
}

// probeWithConn sends a Binding request from conn to server, resending after
// each rto with no reply, up to maxRetrans times. Replies must come from the
// server's address and decode as Binding success; XOR-MAPPED-ADDRESS is
// preferred over the legacy MAPPED-ADDRESS, which some NATs rewrite.
func probeWithConn(ctx context.Context, conn *net.UDPConn, server string, rto time.Duration, maxRetrans uint) (*net.UDPAddr, error) {
	srv, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return nil, err
	}
	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest, stun.Fingerprint)

	buf := make([]byte, 1500)

	defer conn.SetReadDeadline(time.Time{})

	for attempt := uint(0); attempt <= maxRetrans; attempt++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		if _, err := conn.WriteToUDP(req.Raw, srv); err != nil {
			return nil, err
		}

		for {
			if err := conn.SetReadDeadline(time.Now().Add(rto)); err != nil {
				return nil, err
			}
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break
				}
				return nil, err
			}
			if !from.IP.Equal(srv.IP) || from.Port != srv.Port {
				continue
			}
			var m stun.Message
			m.Raw = buf[:n]
			if err := m.Decode(); err != nil || m.Type != stun.BindingSuccess {
				continue
			}
			var xor stun.XORMappedAddress
			if err := xor.GetFrom(&m); err == nil {
				return &net.UDPAddr{IP: xor.IP, Port: xor.Port}, nil
			}
			var ma stun.MappedAddress
			if err := ma.GetFrom(&m); err == nil {
				return &net.UDPAddr{IP: ma.IP, Port: ma.Port}, nil
			}
		}
	}
	return nil, fmt.Errorf("no STUN from %s", server)
}
