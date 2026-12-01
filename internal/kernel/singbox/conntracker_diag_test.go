package singbox

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/bufio"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/time/rate"
)

func TestDeviceGateRejectionUsesPolicyCloseFlagPath(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetDeviceLimitFunc(func(string) (int, bool) {
		return 1, true
	})

	first := &testConn{}
	tracker.RoutedConnection(context.Background(), first, testInboundContext("uuid-1", "1.1.1.1"), nil, nil)

	rejected := &testConn{}
	got := tracker.RoutedConnection(context.Background(), rejected, testInboundContext("uuid-1", "1.1.1.2"), nil, nil)
	if !rejected.closed {
		t.Fatal("device-gate rejected TCP connection was not closed")
	}
	if got != rejected {
		t.Fatal("device-gate rejection must return the original unwrapped connection")
	}
}

func TestPacingConvergenceMarksPolicyAndNormalCloseKeepsEstablished(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"u": 7})
	lim := rate.NewLimiter(rate.Limit(1), 0)
	tracker.SetSpeedLimitFunc(func(string) *rate.Limiter { return lim })

	pacing := &trackedConn{
		Conn: &testConn{}, tracker: tracker, uuid: "u", userID: 7,
		ctx: func() context.Context {
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			t.Cleanup(cancel)
			return ctx
		}(),
	}
	pacing.makeCountFunc(new(atomic.Int64), true)(4096)
	if !pacing.policyClose.Load() {
		t.Fatal("pacing-failure convergence did not set the policy-close flag")
	}

	normal := &trackedConn{Conn: &testConn{}, tracker: tracker, uuid: "u", connID: "normal"}
	if err := normal.Close(); err != nil {
		t.Fatal(err)
	}
	if normal.policyClose.Load() || normal.setupFailed.Load() {
		t.Fatal("ordinary close was classified as policy or dial failure")
	}
}

func TestCloseByUUIDMarksAllTrackedConnectionsPolicy(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tcp := tracker.RoutedConnection(context.Background(), &testConn{}, testInboundContext("uuid-1", "1.1.1.1"), nil, nil).(*trackedConn)
	packetBase, packetPeer := net.Pipe()
	defer packetPeer.Close()
	packet := tracker.RoutedPacketConnection(context.Background(),
		bufio.NewUnbindPacketConnWithAddr(packetBase, singM.ParseSocksaddr("9.9.9.9:53")),
		testInboundContext("uuid-1", "1.1.1.2"), nil, nil).(*trackedPacketConn)

	tracker.CloseByUUID("uuid-1")
	if !tcp.policyClose.Load() {
		t.Fatal("CloseByUUID did not mark TCP connection policy-close")
	}
	if !packet.policyClose.Load() {
		t.Fatal("CloseByUUID did not mark UDP connection policy-close")
	}
}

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
