package ioutil

import (
	"io"
	"net"

	"github.com/floating-cat/heteroglossia/util/errors"
)

type bytesReadPreloadConn struct {
	preloadBs []byte
	net.Conn
}

var _ net.Conn = (*bytesReadPreloadConn)(nil)
var _ io.ReaderFrom = (*bytesReadPreloadConn)(nil)
var _ io.WriterTo = (*bytesReadPreloadConn)(nil)
var _ CloseWriter = (*bytesReadPreloadConn)(nil)

func NewBytesReadPreloadConn(preloadBs []byte, conn net.Conn) net.Conn {
	if len(preloadBs) > 0 {
		return &bytesReadPreloadConn{preloadBs, conn}
	}
	return conn
}

func (c *bytesReadPreloadConn) Read(p []byte) (n int, err error) {
	if len(c.preloadBs) == 0 {
		return c.Conn.Read(p)
	}
	n = copy(p, c.preloadBs)
	if n == len(c.preloadBs) {
		c.preloadBs = nil
	} else {
		c.preloadBs = c.preloadBs[n:]
	}
	// Return immediately, because the io.Reader documentation says:
	// If some data is available but not len(p) bytes, Read conventionally
	// returns what is available instead of waiting for more.
	// If Read also reads from the connection here, the caller cannot send the
	// preload bytes, and Read blocks. The server still waits for the first
	// request, so it does not send data back.
	return n, nil
}

func (c *bytesReadPreloadConn) ReadFrom(r io.Reader) (n int64, err error) {
	return io.Copy(c.Conn, r)
}

func (c *bytesReadPreloadConn) WriteTo(w io.Writer) (n int64, err error) {
	if len(c.preloadBs) > 0 {
		count, err := w.Write(c.preloadBs)
		c.preloadBs = c.preloadBs[count:]
		n = int64(count)
		if err != nil {
			return n, errors.WithStack(err)
		}
	}
	count, err := io.Copy(w, c.Conn)
	return n + count, err
}

func (c *bytesReadPreloadConn) CloseWrite() error {
	return CloseWrite(c.Conn)
}
