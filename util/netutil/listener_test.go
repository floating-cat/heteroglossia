package netutil

import (
	"context"
	"io"
	"net"
	"testing"

	"github.com/floating-cat/heteroglossia/util/testutil/testconst"
	"github.com/shoenig/test/must"
)

func TestConnListenerAcceptsPushedConn(t *testing.T) {
	ln := NewConnListener(t.Context())
	defer func() {
		_ = ln.Close()
	}()
	conn, peer := net.Pipe()
	defer func() {
		_ = conn.Close()
		_ = peer.Close()
	}()

	pushed := make(chan bool, 1)
	go func() {
		pushed <- ln.Push(conn)
	}()
	accepted, err := ln.Accept()
	must.NoError(t, err)
	must.EqOp(t, conn, accepted)
	must.True(t, <-pushed)
}

func TestConnListenerClose(t *testing.T) {
	ln := NewConnListener(t.Context())
	must.NoError(t, ln.Close())

	_, err := ln.Accept()
	must.Error(t, err)
	// Push closes the connection that the closed listener cannot accept.
	conn, peer := net.Pipe()
	defer func() {
		_ = conn.Close()
		_ = peer.Close()
	}()
	must.False(t, ln.Push(conn))
	_, err = peer.Read(make([]byte, 1))
	must.Error(t, err)
}

func TestListenTCPAndServeStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	addrs := make(chan net.Addr, 1)
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- ListenTCPAndServeWithListenerCallback(ctx, IPv4LocalhostAnyPort,
			func(conn *net.TCPConn) {
				_, _ = io.WriteString(conn, "hello")
				_ = conn.Close()
			},
			func(ln net.Listener) {
				addrs <- ln.Addr()
			},
			nil)
	}()

	conn, err := net.DialTimeout("tcp", (<-addrs).String(), testconst.OperationTimeout)
	must.NoError(t, err)
	defer func() {
		_ = conn.Close()
	}()
	bs, err := io.ReadAll(conn)
	must.NoError(t, err)
	must.EqOp(t, "hello", string(bs))

	cancel()
	must.NoError(t, <-serveErr)
}
