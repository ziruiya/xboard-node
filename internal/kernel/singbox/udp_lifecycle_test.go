package singbox

import (
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"

	"github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

// UDP-0 lifecycle experiment (N1-12-UDP-DRAIN): a SOCKS5 UDP association
// and a TCP stream are opened through a live kernel; a routing change
// then forces an instance replacement. Behavior measured on UMIDORI
// (2026-11-29) and asserted here so the investigation stays testable:
//
//   - During the 5s drain window BOTH the TCP stream and the UDP
//     association keep flowing: a SOCKS association lives on a
//     dedicated per-association UDP socket plus its control TCP
//     connection, and both are tracked connections of the old instance,
//     so the drain incidentally shelters them.
//   - The association dies when the drain expires and recycleOldBox
//     hard-closes the old box (ConnectionManager.CloseAll + router
//     context cancel). Nothing migrates it to the new instance, whose
//     listener has no state for it.
//   - A NEW association through the replacement instance works at once.
//
// (QUIC-class inbounds differ: their shared listener socket IS closed
// synchronously by startLocked, so their associations die at once —
// see the UDP-0 report. The invariant across protocols is that no UDP
// association survives an instance replacement.)
func TestUDPLifecycleAcrossInstanceReplacement(t *testing.T) {
	// This fixture reserves its proxy port with a TCPv6 wildcard socket.
	// Muse's failures classify as the host lacking that capability, not a
	// UDP lifecycle failure; keep running wherever TCPv6 binding is available.
	reserved, err := net.Listen("tcp6", "[::]:0")
	if err != nil {
		if errors.Is(err, syscall.EAFNOSUPPORT) ||
			errors.Is(err, syscall.EPROTONOSUPPORT) ||
			errors.Is(err, syscall.EADDRNOTAVAIL) {
			t.Skipf("TCPv6 wildcard binding is unavailable: %v", err)
		}
		t.Fatalf("reserve TCPv6 proxy port: %v", err)
	}
	port := reserved.Addr().(*net.TCPAddr).Port
	if err := reserved.Close(); err != nil {
		t.Fatalf("release reserved proxy port: %v", err)
	}

	// UDP echo server.
	udpEcho, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	var echoSeen atomic.Int64
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpEcho.ReadFrom(buf)
			if err != nil {
				return
			}
			echoSeen.Add(1)
			_, _ = udpEcho.WriteTo(buf[:n], addr)
		}
	}()
	udpEchoAddr := udpEcho.LocalAddr().(*net.UDPAddr)

	tcpEcho := routingTestEcho(t)

	// The generated config blocks private ranges by default; allow the
	// loopback echo destinations explicitly in BOTH specs so the only
	// difference at replacement time is one extra harmless rule.
	udpAllow := map[string]any{
		"ip_cidr":  []string{"127.0.0.1/32"},
		"port":     []int{udpEchoAddr.Port},
		"outbound": "direct",
	}
	tcpAllow := routingTestAllow(tcpEcho)[0]
	spec := model.NodeSpec{Protocol: "socks", ServerPort: port}
	users := []model.UserSpec{{ID: 1, UUID: "loopback-user"}}
	// FIX2-N1: the loopback allow rules are local-operator routes
	// (kcfg.CustomRoute), the only source that precedes the private block.
	s := New(config.KernelConfig{LogLevel: "debug", CustomRoute: []map[string]any{udpAllow, tcpAllow}})
	s.platform = batch5Platform{}
	if err := s.Start(&spec, users, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()

	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)
	newAssociation := func() net.PacketConn {
		t.Helper()
		tcpConn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("associate control dial: %v", err)
		}
		response, err := socks.ClientHandshake5(tcpConn, socks5.CommandUDPAssociate, metadata.ParseSocksaddr("0.0.0.0:0"), users[0].UUID, users[0].UUID)
		if err != nil {
			t.Fatalf("udp associate handshake: %v", err)
		}
		if response.ReplyCode != socks5.ReplyCodeSuccess {
			t.Fatalf("udp associate reply code %d", response.ReplyCode)
		}
		bind := response.Bind
		t.Logf("associate granted bind %v", bind)
		bindAddr := &net.UDPAddr{IP: bind.Addr.AsSlice(), Port: int(bind.Port)}
		if bindAddr.IP.IsUnspecified() {
			bindAddr.IP = net.IPv4(127, 0, 0, 1)
		}
		udpConn, err := net.DialUDP("udp", nil, bindAddr)
		if err != nil {
			t.Fatalf("associate udp dial: %v", err)
		}
		return socks.NewAssociatePacketConn(udpConn, metadata.ParseSocksaddr(udpEchoAddr.String()), tcpConn)
	}
	udpRoundTrip := func(conn net.PacketConn, payload string, timeout time.Duration) error {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		if _, err := conn.WriteTo([]byte(payload), udpEchoAddr); err != nil {
			return fmt.Errorf("write: %w", err)
		}
		buf := make([]byte, 2048)
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}
		if string(buf[:n]) != payload {
			return fmt.Errorf("echo got %q, want %q", buf[:n], payload)
		}
		return nil
	}

	assoc := newAssociation()
	defer assoc.Close()
	t.Logf("proxy port %d, udp echo port %d", port, udpEchoAddr.Port)
	defer func() { t.Logf("echo server saw %d datagrams", echoSeen.Load()) }()
	if err := udpRoundTrip(assoc, "seq-1", 2*time.Second); err != nil {
		t.Fatalf("pre-replacement seq-1: %v", err)
	}
	if err := udpRoundTrip(assoc, "seq-2", 2*time.Second); err != nil {
		t.Fatalf("pre-replacement seq-2: %v", err)
	}

	tcpConn, err := connectAuthTestProxy("socks", proxyAddr, tcpEcho.Addr().String(), users[0].UUID, users[0].UUID)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	if err := authTestEcho(tcpConn, "before"); err != nil {
		t.Fatalf("tcp before replacement: %v", err)
	}

	// Force an instance replacement via a routing change (same port,
	// same users, same protocol — only the route rules move).
	replacement := spec
	s.cfg.CustomRoute = []map[string]any{udpAllow, tcpAllow, {
		"ip_cidr":  []string{"127.0.0.1/32"},
		"port":     []int{9},
		"outbound": "direct",
	}}
	swapStart := time.Now()
	if err := s.Reload(&replacement, users, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	t.Logf("instance replacement (Reload) took %v", time.Since(swapStart))

	// TCP: the established stream is protected by the drain.
	if err := authTestEcho(tcpConn, "during-drain"); err != nil {
		t.Fatalf("tcp during drain: %v", err)
	}

	// UDP inside the drain window: the association is still alive —
	// the drain shelters it incidentally (see the header comment).
	if err := udpRoundTrip(assoc, "seq-3", 2*time.Second); err != nil {
		t.Fatalf("udp during drain: %v", err)
	}

	// Probe until the association dies. The drain deadline is a fixed
	// 5s wall clock from the recycle start, so death must land shortly
	// after it — and it must come: nothing migrates the association.
	deadline := swapStart.Add(12 * time.Second)
	seq := 4
	var diedAt time.Duration
	for time.Now().Before(deadline) {
		probeStart := time.Now()
		err := udpRoundTrip(assoc, fmt.Sprintf("seq-%d", seq), 700*time.Millisecond)
		seq++
		if err != nil {
			diedAt = time.Since(swapStart)
			t.Logf("old UDP association died %v after replacement (probe %v, error: %v)",
				diedAt, time.Since(probeStart), err)
			break
		}
		time.Sleep(400 * time.Millisecond)
	}
	if diedAt == 0 {
		t.Fatal("UDP association still alive 12s after replacement; UDP-0 conclusion needs revisiting")
	}
	if diedAt < 4*time.Second {
		t.Fatalf("association died after only %v, before the 5s drain could expire", diedAt)
	}

	// The replacement instance itself is healthy: a fresh association
	// echoes immediately.
	assoc2 := newAssociation()
	defer assoc2.Close()
	if err := udpRoundTrip(assoc2, "seq-final", 2*time.Second); err != nil {
		t.Fatalf("new association after replacement: %v", err)
	}
}
