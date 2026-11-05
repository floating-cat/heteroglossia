package sq_carrier

import (
	"net"

	"github.com/floating-cat/heteroglossia/util/ioutil"
	"github.com/quic-go/quic-go"
)

// streamConn adapts a QUIC stream into a net.Conn. A *quic.Stream has
// Read/Write/SetDeadline, but it does not have LocalAddr/RemoteAddr. streamConn
// takes these addresses from the connection that owns the stream.
type streamConn struct {
	*quic.Stream
	quicConn *quic.Conn
}

var _ net.Conn = (*streamConn)(nil)
var _ ioutil.CloseWriter = (*streamConn)(nil)

func newStreamConn(stream *quic.Stream, conn *quic.Conn) *streamConn {
	return &streamConn{Stream: stream, quicConn: conn}
}

func (c *streamConn) CloseWrite() error {
	return c.Stream.Close()
}

// Close closes both directions of the stream. quic.Stream.Close closes only the
// send side and does not stop pending reads, so Close also cancels the receive
// side. This gives streamConn the close semantics of net.Conn, and it unblocks
// each Read that is in progress.
func (c *streamConn) Close() error {
	c.Stream.CancelRead(streamConnCloseErrCode)
	return c.Stream.Close()
}

func (c *streamConn) LocalAddr() net.Addr  { return c.quicConn.LocalAddr() }
func (c *streamConn) RemoteAddr() net.Addr { return c.quicConn.RemoteAddr() }
