package singbox

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	singM "github.com/sagernet/sing/common/metadata"
)

// LOG-1-R1 M-03: the tracked wrappers must not truncate handshake
// callbacks implemented by the WRAPPED connection. When the inner
// connection implements N.HandshakeFailure / N.HandshakeSuccess, the
// wrapper records its diagnostic flag AND forwards the call with its
// semantics and return value preserved; when it does not, the wrapper
// keeps the previous nil-return behavior.

var errInnerHandshake = errors.New("inner handshake sentinel")

type handshakeTCPConn struct {
	net.Conn
	failCalls    int
	successCalls int
	seenErr      error
}

func (c *handshakeTCPConn) HandshakeFailure(err error) error {
	c.failCalls++
	c.seenErr = err
	return errInnerHandshake
}

func (c *handshakeTCPConn) HandshakeSuccess() error {
	c.successCalls++
	return errInnerHandshake
}

func TestTrackedConnForwardsHandshakeCallbacks(t *testing.T) {
	inner := &handshakeTCPConn{}
	tracked := &trackedConn{Conn: inner}

	dialErr := errors.New("dial failed")
	if err := tracked.HandshakeFailure(dialErr); !errors.Is(err, errInnerHandshake) {
		t.Fatalf("HandshakeFailure return = %v, want the inner connection's return value", err)
	}
	if inner.failCalls != 1 || !errors.Is(inner.seenErr, dialErr) {
		t.Fatalf("inner HandshakeFailure not forwarded: calls=%d err=%v", inner.failCalls, inner.seenErr)
	}
	if !tracked.setupFailed.Load() {
		t.Fatal("setupFailed not recorded on HandshakeFailure")
	}
	if err := tracked.HandshakeSuccess(); !errors.Is(err, errInnerHandshake) {
		t.Fatalf("HandshakeSuccess return = %v, want the inner connection's return value", err)
	}
	if inner.successCalls != 1 {
		t.Fatalf("inner HandshakeSuccess not forwarded: calls=%d", inner.successCalls)
	}
	if tracked.setupFailed.Load() {
		t.Fatal("setupFailed not cleared on HandshakeSuccess")
	}
}

func TestTrackedConnHandshakeWithoutInnerCallback(t *testing.T) {
	tracked := &trackedConn{Conn: &testConn{}}
	if err := tracked.HandshakeFailure(errors.New("dial failed")); err != nil {
		t.Fatalf("HandshakeFailure return = %v, want nil for a plain connection", err)
	}
	if err := tracked.HandshakeSuccess(); err != nil {
		t.Fatalf("HandshakeSuccess return = %v, want nil for a plain connection", err)
	}
}

type handshakePacketConn struct {
	failCalls    int
	successCalls int
	seenErr      error
}

func (c *handshakePacketConn) ReadPacket(buffer *buf.Buffer) (singM.Socksaddr, error) {
	return singM.Socksaddr{}, io.EOF
}

func (c *handshakePacketConn) WritePacket(buffer *buf.Buffer, destination singM.Socksaddr) error {
	return nil
}

func (c *handshakePacketConn) Close() error { return nil }

func (c *handshakePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1053}
}

func (c *handshakePacketConn) SetDeadline(t time.Time) error      { return nil }
func (c *handshakePacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *handshakePacketConn) SetWriteDeadline(t time.Time) error { return nil }

func (c *handshakePacketConn) HandshakeFailure(err error) error {
	c.failCalls++
	c.seenErr = err
	return errInnerHandshake
}

func (c *handshakePacketConn) HandshakeSuccess() error {
	c.successCalls++
	return errInnerHandshake
}

func TestTrackedPacketConnForwardsHandshakeCallbacks(t *testing.T) {
	inner := &handshakePacketConn{}
	tracked := &trackedPacketConn{PacketConn: inner}

	dialErr := errors.New("packet dial failed")
	if err := tracked.HandshakeFailure(dialErr); !errors.Is(err, errInnerHandshake) {
		t.Fatalf("HandshakeFailure return = %v, want the inner connection's return value", err)
	}
	if inner.failCalls != 1 || !errors.Is(inner.seenErr, dialErr) {
		t.Fatalf("inner HandshakeFailure not forwarded: calls=%d err=%v", inner.failCalls, inner.seenErr)
	}
	if !tracked.setupFailed.Load() {
		t.Fatal("setupFailed not recorded on HandshakeFailure")
	}
	if err := tracked.HandshakeSuccess(); !errors.Is(err, errInnerHandshake) {
		t.Fatalf("HandshakeSuccess return = %v, want the inner connection's return value", err)
	}
	if inner.successCalls != 1 {
		t.Fatalf("inner HandshakeSuccess not forwarded: calls=%d", inner.successCalls)
	}
	if tracked.setupFailed.Load() {
		t.Fatal("setupFailed not cleared on HandshakeSuccess")
	}
}
