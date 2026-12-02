package singbox

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/bufio"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The kernel (sing-box route/conn.go ConnectionManager) signals outbound
// setup failure by calling N.CloseOnHandshakeFailure on the routed
// connection, which type-asserts N.HandshakeFailure before Close, and
// signals success via N.ReportConnHandshakeSuccess /
// N.ReportPacketConnHandshakeSuccess. These tests drive the tracked
// connections through those exact helpers and verify the diagnostic
// setup-failed flag that Close passes to diagnostics.Session.Close.

func TestTrackedConnHandshakeFailureMarksConnectError(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	base := &testConn{}
	wrapped := tracker.RoutedConnection(context.Background(), base, testInboundContext("uuid-1", "1.1.1.1"), nil, nil)
	tracked, ok := wrapped.(*trackedConn)
	if !ok {
		t.Fatalf("wrapped type = %T, want *trackedConn", wrapped)
	}
	if _, ok := wrapped.(N.HandshakeFailure); !ok {
		t.Fatal("trackedConn does not implement N.HandshakeFailure; kernel dial failures would be invisible")
	}
	if _, ok := wrapped.(N.HandshakeSuccess); !ok {
		t.Fatal("trackedConn does not implement N.HandshakeSuccess")
	}
	if tracked.setupFailed.Load() {
		t.Fatal("setupFailed set before any kernel signal")
	}

	// Exactly what the connection manager does on a dial failure.
	_ = N.CloseOnHandshakeFailure(wrapped, nil, errors.New("dial tcp 203.0.113.1:443: connect: connection refused"))
	if !tracked.setupFailed.Load() {
		t.Fatal("setupFailed not set after HandshakeFailure; Close would report no connect error")
	}
	if !base.closed {
		t.Fatal("underlying connection not closed by CloseOnHandshakeFailure")
	}
}

func TestTrackedConnHandshakeSuccessKeepsConnectErrorClear(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	base := &testConn{}
	wrapped := tracker.RoutedConnection(context.Background(), base, testInboundContext("uuid-1", "1.1.1.1"), nil, nil)
	tracked := wrapped.(*trackedConn)

	// Exactly what the connection manager does after a successful dial.
	if err := N.ReportConnHandshakeSuccess(wrapped, base); err != nil {
		t.Fatalf("ReportConnHandshakeSuccess() error = %v", err)
	}
	if tracked.setupFailed.Load() {
		t.Fatal("setupFailed set after handshake success")
	}
	// A later ordinary close (peer disconnect) must stay a non-error.
	if err := wrapped.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if tracked.setupFailed.Load() {
		t.Fatal("setupFailed set by ordinary close")
	}
}

func TestTrackedPacketConnHandshakeFailureMarksConnectError(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	udp, peer := net.Pipe()
	defer peer.Close()
	_ = udp.SetDeadline(time.Now().Add(3 * time.Second))
	wrapped := tracker.RoutedPacketConnection(context.Background(),
		bufio.NewUnbindPacketConnWithAddr(udp, singM.ParseSocksaddr("9.9.9.9:53")),
		testInboundContext("uuid-1", "1.1.1.1"), nil, nil)
	tracked, ok := wrapped.(*trackedPacketConn)
	if !ok {
		t.Fatalf("wrapped type = %T, want *trackedPacketConn", wrapped)
	}
	if _, ok := wrapped.(N.HandshakeFailure); !ok {
		t.Fatal("trackedPacketConn does not implement N.HandshakeFailure")
	}
	if _, ok := wrapped.(N.HandshakeSuccess); !ok {
		t.Fatal("trackedPacketConn does not implement N.HandshakeSuccess")
	}

	_ = N.CloseOnHandshakeFailure(wrapped, nil, errors.New("dial udp 203.0.113.1:53: connect: network unreachable"))
	if !tracked.setupFailed.Load() {
		t.Fatal("setupFailed not set after packet HandshakeFailure")
	}
}

func TestTrackedPacketConnHandshakeSuccessKeepsConnectErrorClear(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	udp, peer := net.Pipe()
	defer peer.Close()
	_ = udp.SetDeadline(time.Now().Add(3 * time.Second))
	wrapped := tracker.RoutedPacketConnection(context.Background(),
		bufio.NewUnbindPacketConnWithAddr(udp, singM.ParseSocksaddr("9.9.9.9:53")),
		testInboundContext("uuid-1", "1.1.1.1"), nil, nil)
	tracked := wrapped.(*trackedPacketConn)

	// The remote conn argument is only forwarded to
	// PacketConnHandshakeSuccess implementations; ours reports via
	// HandshakeSuccess, so any net.PacketConn satisfies the call.
	remote, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	if err := N.ReportPacketConnHandshakeSuccess(wrapped, remote); err != nil {
		t.Fatalf("ReportPacketConnHandshakeSuccess() error = %v", err)
	}
	if tracked.setupFailed.Load() {
		t.Fatal("setupFailed set after packet handshake success")
	}
	if err := wrapped.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if tracked.setupFailed.Load() {
		t.Fatal("setupFailed set by ordinary packet close")
	}
}

func TestDNSQuestionName(t *testing.T) {
	query := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x03, 'w', 'w', 'w', 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	if got := dnsQuestionName(query); got != "www.example" {
		t.Fatalf("dnsQuestionName() = %q, want www.example", got)
	}
	response := append([]byte(nil), query...)
	response[2] |= 0x80
	if got := dnsQuestionName(response); got != "" {
		t.Fatalf("dnsQuestionName() accepted a DNS response: %q", got)
	}
	if got := dnsQuestionName([]byte{0x12}); got != "" {
		t.Fatalf("dnsQuestionName() accepted a malformed packet: %q", got)
	}
}
