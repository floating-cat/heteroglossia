package ioutil

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/shoenig/test/must"
)

func TestBytesReadPreloadConnReadsPreloadFirst(t *testing.T) {
	conn, peer := net.Pipe()
	defer func() {
		_ = conn.Close()
		_ = peer.Close()
	}()
	preloadConn := NewBytesReadPreloadConn([]byte("abc"), conn)
	// A read of conn would fail at this deadline. Thus, the reads of the
	// preload bytes must not read conn.
	must.NoError(t, conn.SetReadDeadline(time.Now().Add(-time.Second)))

	buf := make([]byte, 2)
	n, err := preloadConn.Read(buf)
	must.NoError(t, err)
	must.EqOp(t, "ab", string(buf[:n]))
	// Read returns the remaining preload byte, and does not wait to fill buf.
	n, err = preloadConn.Read(buf)
	must.NoError(t, err)
	must.EqOp(t, "c", string(buf[:n]))

	// After the preload bytes, Read reads conn.
	must.NoError(t, conn.SetReadDeadline(time.Time{}))
	go func() {
		_, _ = peer.Write([]byte("de"))
	}()
	n, err = preloadConn.Read(buf)
	must.NoError(t, err)
	must.EqOp(t, "de", string(buf[:n]))
}

func TestBytesReadPreloadConnWriteTo(t *testing.T) {
	conn, peer := net.Pipe()
	defer func() {
		_ = conn.Close()
		_ = peer.Close()
	}()
	preloadConn := NewBytesReadPreloadConn([]byte("abc"), conn)
	go func() {
		_, _ = peer.Write([]byte("def"))
		_ = peer.Close()
	}()

	var buf bytes.Buffer
	n, err := preloadConn.(io.WriterTo).WriteTo(&buf)
	must.NoError(t, err)
	must.EqOp(t, int64(6), n)
	must.EqOp(t, "abcdef", buf.String())
}
