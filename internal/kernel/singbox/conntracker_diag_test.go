package singbox

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/diagnostics"
	"github.com/sagernet/sing/common/bufio"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/time/rate"
)

func TestTrackedCloseKeepsM1SetupFailureAndForensicReasonIndependent(t *testing.T) {
	tests := []struct {
		name        string
		setupFailed bool
		policyClose bool
		wantErrors  uint64
		wantPolicy  uint64
		wantDial    uint64
	}{
		{name: "setup failure with policy close", setupFailed: true, policyClose: true, wantErrors: 1, wantPolicy: 1},
		{name: "policy close without setup failure", policyClose: true, wantPolicy: 1},
		{name: "setup failure without policy close", setupFailed: true, wantErrors: 1, wantDial: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reports := make(chan json.RawMessage, 2)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("read report: %v", err)
				} else {
					reports <- append(json.RawMessage(nil), body...)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"ack":true,"code":"QUEUED"}`))
			}))
			defer server.Close()

			caPath := filepath.Join(t.TempDir(), "test-ca.pem")
			certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("SSL_CERT_FILE", caPath)
			stateDir := t.TempDir()
			// Provision the deployment marker before construction so NewChannel
			// consumes it and completes the startup dirty mark before tracking opens.
			if err := os.WriteFile(filepath.Join(stateDir, diagnostics.FirstInitMarkerName), []byte("authorization"), 0o600); err != nil {
				t.Fatal(err)
			}
			channel, err := diagnostics.NewChannel(server.URL, "token", stateDir, 99)
			if err != nil {
				t.Fatal(err)
			}
			tablePath := filepath.Join(t.TempDir(), "asn.json")
			if err := os.WriteFile(tablePath, []byte(`{"version":1,"groups":{},"ranges":{"64512":["192.0.2.0/24"]}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			table, err := diagnostics.LoadASNTable(tablePath)
			if err != nil {
				t.Fatal(err)
			}
			collector := diagnostics.NewCollector(channel, table, 42)
			generation := uint64(1)
			collector.SetGeneration(&generation)
			session := collector.Open(7, netip.MustParseAddr("192.0.2.1"),
				netip.MustParseAddr("198.51.100.9"), false, 443)
			if session == nil {
				t.Fatal("collector did not create diagnostic session")
			}
			tracked := &trackedConn{diagnostic: session, Conn: &testConn{}, tracker: NewConnTracker(0)}
			if tt.policyClose {
				tracked.policyClose.Store(true)
			}
			if tt.setupFailed {
				if err := tracked.HandshakeFailure(errors.New("simulated setup failure")); err != nil {
					t.Fatal(err)
				}
			}
			if err := tracked.Close(); err != nil {
				t.Fatal(err)
			}

			generation++
			collector.SetGeneration(&generation)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				channel.Run(ctx)
				close(done)
			}()
			defer func() {
				cancel()
				<-done
			}()

			seenM1, seenForensic := false, false
			deadline := time.After(5 * time.Second)
			for !seenM1 || !seenForensic {
				select {
				case raw := <-reports:
					var envelope struct {
						Type string `json:"type"`
					}
					if err := json.Unmarshal(raw, &envelope); err != nil {
						t.Fatal(err)
					}
					switch envelope.Type {
					case "diag.m1.v1":
						var report diagnostics.Report
						if err := json.Unmarshal(raw, &report); err != nil {
							t.Fatal(err)
						}
						if len(report.Users) != 1 || report.Users[0].Errors != tt.wantErrors {
							t.Errorf("M1 errors=%v, want %d", report.Users, tt.wantErrors)
						}
						seenM1 = true
					case "diag.forensic.v1":
						var report diagnostics.ForensicReport
						if err := json.Unmarshal(raw, &report); err != nil {
							t.Fatal(err)
						}
						if len(report.Rows) != 1 ||
							report.Rows[0].TaxonomyPolicyClose != tt.wantPolicy ||
							report.Rows[0].TaxonomyDialFail != tt.wantDial {
							t.Errorf("forensic taxonomy=%+v, want policy=%d dial_fail=%d",
								report.Rows, tt.wantPolicy, tt.wantDial)
						}
						seenForensic = true
					}
				case <-deadline:
					t.Fatal(fmt.Sprintf("timed out waiting for final reports (M1=%v forensic=%v)", seenM1, seenForensic))
				}
			}
		})
	}
}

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
