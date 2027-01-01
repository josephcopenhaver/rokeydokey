package secure

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go"
)

// punchPayload is sent toward the peer to open a NAT mapping. Its first byte
// has bits 6 and 7 clear (< 0x40) so quic-go rejects it immediately as a
// non-QUIC packet instead of queuing it for processing.
const punchPayload = "\x07rkpunch"

// Punching starts fast so a client that dials right away gets through
// quickly, then slows to a rate that only has to keep the NAT mapping from
// expiring until a client arrives.
const (
	punchFastInterval = 200 * time.Millisecond
	punchFastPeriod   = 5 * time.Second
	punchSlowInterval = 15 * time.Second
)

// Interactive sessions notice a dead peer faster than a bulk transfer
// would want to.
const (
	idleTimeout     = 15 * time.Second
	keepAlivePeriod = 5 * time.Second
)

// minPacketSize is the smallest UDP payload every QUIC path must carry (RFC
// 9000 section 14). quic-go otherwise starts at 1280 and drops to 1200 only
// when the local socket rejects the write, which misses a smaller MTU
// further along the path: tunnels, VPNs, and IPv6 links at the 1280 minimum
// drop those packets silently and the handshake times out. Path MTU
// discovery still grows the size once the connection is up.
const minPacketSize = 1200

// ValidNetwork verifies a -network flag value before any I/O starts.
func ValidNetwork(network string) error {
	switch network {
	case "udp4", "udp6", "udp":
		return nil
	}
	return fmt.Errorf("invalid -network %q: must be udp4, udp6, or udp", network)
}

// resolveUDPAddr exists because net.ResolveUDPAddr does not take a context.
func resolveUDPAddr(ctx context.Context, network, remoteAddr string) (*net.UDPAddr, error) {
	resolver := net.DefaultResolver

	host, service, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return nil, err
	}
	port, err := resolver.LookupPort(ctx, network, service)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return &net.UDPAddr{Port: port}, nil
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		if ip := net.IP(addr.AsSlice()).To16(); ip != nil {
			// mirrors net.ipv4only and net.ipv6only, which reject IPv4-mapped
			switch network {
			case "udp4":
				if ip.To4() == nil {
					return nil, &net.AddrError{Err: "no suitable address found", Addr: host}
				}
			case "udp6":
				if ip.To4() != nil {
					return nil, &net.AddrError{Err: "no suitable address found", Addr: host}
				}
			}
			return &net.UDPAddr{IP: ip, Port: port, Zone: addr.Zone()}, nil
		}
	}

	var ipNet string
	switch network {
	case "udp4":
		ipNet = "ip4"
	case "udp6":
		ipNet = "ip6"
	default:
		ipNet = "ip"
	}

	ipAddrs, err := resolver.LookupNetIP(ctx, ipNet, host)
	if err != nil {
		return nil, err
	}
	if len(ipAddrs) == 0 {
		return nil, &net.AddrError{Err: "no suitable address found", Addr: host}
	}

	// net.ResolveUDPAddr prefers IPv4 when the network is "udp" and the host
	// is not an IPv6 literal. LookupNetIP returns RFC 6724 order instead, so
	// keep the old preference so the punch target matches the family that
	// the peer dials.
	ipAddr := ipAddrs[0].Unmap()
	if ipNet == "ip" && !ipAddr.Is4() {
		for _, v := range ipAddrs[1:] {
			v = v.Unmap()
			if v.Is4() {
				ipAddr = v
				break
			}
		}
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ipAddr, uint16(port))), nil
}

// Transport is a UDP socket wrapped by a QUIC transport. One Transport can
// listen, dial, and punch, all from the same port, so the NAT mapping a
// punch opens is the one the session flows through.
type Transport struct {
	conn *net.UDPConn
	tr   *quic.Transport
}

// NewTransport binds a UDP socket on the given network and local port
// (0 picks a random port).
func NewTransport(network string, localPort int) (*Transport, error) {
	if err := ValidNetwork(network); err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP(network, &net.UDPAddr{Port: localPort})
	if err != nil {
		return nil, fmt.Errorf("bind UDP port %d: %w", localPort, err)
	}
	return &Transport{conn: conn, tr: &quic.Transport{Conn: conn}}, nil
}

// LocalPort returns the bound UDP port.
func (t *Transport) LocalPort() int {
	return t.conn.LocalAddr().(*net.UDPAddr).Port
}

// Close shuts down the transport and its socket.
func (t *Transport) Close() error {
	err := t.tr.Close()
	if cerr := t.conn.Close(); err == nil {
		err = cerr
	}
	return err
}

// StartPunch sends a small non-QUIC datagram toward remoteAddr every 200ms
// for 5 seconds, then every 15 seconds, until the returned function is
// called. Each call starts the fast phase over. Both peers must use fixed
// ports and know each other's public address.
func (t *Transport) StartPunch(ctx context.Context, network, remoteAddr string) (stop func(), err error) {
	target, err := resolveUDPAddr(ctx, network, remoteAddr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		punchLoop(ctx, func() { _, _ = t.tr.WriteTo([]byte(punchPayload), target) })
	}()
	return func() {
		cancel()
		<-done
	}, nil
}

// punchLoop calls send on StartPunch's schedule until ctx is done. The
// switch to the slow rate goes by elapsed time, not a tick count, so ticks a
// sleeping machine drops do not stretch the fast phase.
func punchLoop(ctx context.Context, send func()) {
	start := time.Now()
	ticker := time.NewTicker(punchFastInterval)
	defer ticker.Stop()
	slow := false
	ctxDone := ctx.Done()
	for {
		select {
		case <-ctxDone:
			return
		case <-ticker.C:
			send()
			if !slow && time.Since(start) >= punchFastPeriod {
				slow = true
				ticker.Reset(punchSlowInterval)
			}
		}
	}
}

func quicConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:    idleTimeout,
		KeepAlivePeriod:   keepAlivePeriod,
		InitialPacketSize: minPacketSize,
	}
}

// baseTLSConfig is the TLS 1.3 config both roles share. It presents the
// identity key, verifies the peer's fingerprint, and accepts only the
// cryptographic profile in profile.go.
func baseTLSConfig(key *mldsa.PrivateKey, expectedPeerFP string) (*tls.Config, error) {
	if errCipherPin != nil {
		return nil, errCipherPin
	}
	cert, err := makeTLSCert(key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{profileKeyExchange},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyPeerFingerprint(rawCerts, expectedPeerFP)
		},
		VerifyConnection:       checkProfile,
		NextProtos:             []string{AppName},
		MinVersion:             profileTLSVersion,
		MaxVersion:             profileTLSVersion,
		SessionTicketsDisabled: true, // no resumption: every session does a full handshake
	}, nil
}

// Listen starts a QUIC listener that requires a client certificate and
// accepts only a client whose fingerprint equals expectedPeerFP.
func (t *Transport) Listen(key *mldsa.PrivateKey, expectedPeerFP string) (*quic.Listener, error) {
	tlsConf, err := baseTLSConfig(key, expectedPeerFP)
	if err != nil {
		return nil, err
	}
	tlsConf.ClientAuth = tls.RequireAnyClientCert
	return t.tr.Listen(tlsConf, quicConfig())
}

// Dial connects to remoteAddr, presenting key as the client identity and
// accepting only a server whose fingerprint equals expectedPeerFP.
func (t *Transport) Dial(ctx context.Context, timeout time.Duration, network, remoteAddr string, key *mldsa.PrivateKey, expectedPeerFP string) (*quic.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tlsConf, err := baseTLSConfig(key, expectedPeerFP)
	if err != nil {
		return nil, err
	}
	tlsConf.InsecureSkipVerify = true // self-signed; verified via fingerprint above

	addr, err := resolveUDPAddr(ctx, network, remoteAddr)
	if err != nil {
		return nil, err
	}
	return t.tr.Dial(ctx, addr, tlsConf, quicConfig())
}
