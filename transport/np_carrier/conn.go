package np_carrier

import (
	"io"
	"net"
	"net/http"
	"time"

	"github.com/floating-cat/heteroglossia/util/ioutil"
)

// conn adapts a NaiveProxy CONNECT stream into a net.Conn. The stream has a
// read side, a write side, and optional close hooks. If the peer uses the
// padding protocol, conn applies the payload padding in both directions.
type conn struct {
	r          io.Reader
	w          io.Writer
	closeFunc  func() error
	closeWrite func() error
	localAddr  net.Addr
	remoteAddr net.Addr
}

var _ net.Conn = (*conn)(nil)
var _ ioutil.CloseWriter = (*conn)(nil)

func newConn(r io.Reader, w io.Writer, padding bool, closeFunc, closeWrite func() error, local, remote net.Addr) *conn {
	if padding {
		r = &paddingReader{r: r}
		w = &paddingWriter{w: w}
	}
	return &conn{
		r:          r,
		w:          w,
		closeFunc:  closeFunc,
		closeWrite: closeWrite,
		localAddr:  local,
		remoteAddr: remote,
	}
}

func (c *conn) Read(p []byte) (n int, err error) {
	return c.r.Read(p)
}

func (c *conn) Write(p []byte) (n int, err error) {
	return c.w.Write(p)
}

func (c *conn) CloseWrite() error {
	if c.closeWrite == nil {
		return nil
	}
	return c.closeWrite()
}

func (c *conn) Close() error {
	if c.closeFunc == nil {
		return nil
	}
	return c.closeFunc()
}

func (c *conn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *conn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

// The deadline methods are no-ops. The HTTP/2 stream of the client has no
// deadlines to set. On the server stream, http.ResponseController supports
// deadlines, but no code sets them. Instead, the transport and connection
// timeouts detect dead connections.

func (c *conn) SetDeadline(time.Time) error      { return nil }
func (c *conn) SetReadDeadline(time.Time) error  { return nil }
func (c *conn) SetWriteDeadline(time.Time) error { return nil }

// flushWriter flushes the HTTP/2 response after each write. This sends the
// tunneled bytes immediately and does not keep them in a buffer.
type flushWriter struct {
	w  io.Writer
	rc *http.ResponseController
}

func (fw *flushWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	if err != nil {
		return n, err
	}
	return n, fw.rc.Flush()
}

type tcpStringAddr struct {
	addr string
}

func (a tcpStringAddr) Network() string { return "tcp" }
func (a tcpStringAddr) String() string  { return a.addr }
