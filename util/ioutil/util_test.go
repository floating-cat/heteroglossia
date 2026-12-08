package ioutil

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/floating-cat/heteroglossia/util/testutil/testconst"
	"github.com/shoenig/test/must"
)

func TestReadOnceExpectFull(t *testing.T) {
	buf := make([]byte, 4)
	must.NoError(t, ReadOnceExpectFull(strings.NewReader("abcd"), buf))
	must.EqOp(t, "abcd", string(buf))

	// One read call gives only one byte, so the function must fail and must
	// not read again.
	err := ReadOnceExpectFull(iotest.OneByteReader(strings.NewReader("abcd")), buf)
	must.Error(t, err)
}

func TestReadByUint8(t *testing.T) {
	s, err := ReadStringByUint8(bytes.NewReader([]byte("\x03abcd")))
	must.NoError(t, err)
	must.EqOp(t, "abc", s)

	_, err = ReadByUint8(bytes.NewReader([]byte("\x03ab")))
	must.Error(t, err)
}

// TestPipe connects two TCP connection pairs with Pipe. The data must go in
// both directions. Pipe must return nil after both sides close their write
// sides.
func TestPipe(t *testing.T) {
	left, leftPeer := tcpPair(t)
	right, rightPeer := tcpPair(t)
	pipeErr := make(chan error, 1)
	go func() {
		pipeErr <- Pipe(leftPeer, right)
	}()

	_, err := io.WriteString(left, "ping")
	must.NoError(t, err)
	must.NoError(t, CloseWrite(left))
	must.EqOp(t, "ping", string(readAllWithDeadline(t, rightPeer)))

	_, err = io.WriteString(rightPeer, "pong")
	must.NoError(t, err)
	must.NoError(t, CloseWrite(rightPeer))
	must.EqOp(t, "pong", string(readAllWithDeadline(t, left)))

	select {
	case err := <-pipeErr:
		must.NoError(t, err)
	case <-time.After(testconst.OperationTimeout):
		t.Fatal("Pipe does not return")
	}
}

// tcpPair returns the two ends of a loopback TCP connection. The test cleanup
// closes them.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must.NoError(t, err)
	defer func() {
		_ = ln.Close()
	}()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, _ := ln.Accept()
		accepted <- conn
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	must.NoError(t, err)
	t.Cleanup(func() {
		_ = conn.Close()
	})
	peer := <-accepted
	must.NotNil(t, peer)
	t.Cleanup(func() {
		_ = peer.Close()
	})
	return conn.(*net.TCPConn), peer.(*net.TCPConn)
}

func readAllWithDeadline(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	must.NoError(t, conn.SetReadDeadline(time.Now().Add(testconst.OperationTimeout)))
	bs, err := io.ReadAll(conn)
	must.NoError(t, err)
	return bs
}
