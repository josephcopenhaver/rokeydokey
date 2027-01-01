package secure

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestInitialPacketSize dials a bare UDP socket and checks the size of the
// client's first datagrams. Datagrams carrying Initial packets are padded to
// the starting packet size, so they show what quic-go actually uses: 1200,
// not its implicit 1280.
func TestInitialPacketSize(t *testing.T) {
	t.Parallel()

	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	defer sink.Close()

	cliTr := loopbackTransport(t)
	key := newTestKey(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dialDone := make(chan struct{})
	go func() {
		defer close(dialDone)
		// Nothing answers, so this only ends when cancelled.
		_, _ = cliTr.Dial(ctx, 10*time.Second, "udp4", sink.LocalAddr().String(), key, Fingerprint(key.PublicKey()))
	}()

	// The ML-KEM-1024 key share makes the ClientHello span more than one
	// Initial datagram, so check the first few.
	buf := make([]byte, 64*1024)
	for i := range 2 {
		_ = sink.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := sink.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read datagram %d: %v", i, err)
		}
		if n != minPacketSize {
			t.Errorf("client datagram %d is %d bytes, want %d", i, n, minPacketSize)
		}
	}
	cancel()
	<-dialDone
}
