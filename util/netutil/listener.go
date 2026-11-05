package netutil

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"

	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/quic-go/quic-go"
)

var (
	listenConfig   = net.ListenConfig{KeepAliveConfig: keepAliveConfig}
	serverListener = sync.Map{}
)

func listenTCPAndAccept(ctx context.Context, addr string, listenHandler func(ln net.Listener) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// https://github.com/golang/go/issues/28120
	// ctx in Listen func doesn't cancel listener, so we use cancel() with
	// ln.Close() to close
	ln, err := listenConfig.Listen(ctx, "tcp", addr)
	if err != nil {
		return errors.WithStack(err)
	}
	context.AfterFunc(ctx, func() { _ = ln.Close() })
	serverListener.Store(ln, struct{}{})
	defer serverListener.Delete(ln)

	err = listenHandler(ln)
	if errors.IsClosedOrCanceled(err) {
		return nil
	}
	return err
}

func ListenTCPAndServe(ctx context.Context, addr string, connHandler func(tcpConn *net.TCPConn)) error {
	return ListenTCPAndServeWithListenerCallback(ctx, addr, connHandler, nil, nil)
}

func ListenTCPAndServeWithListenerCallback(ctx context.Context, addr string,
	connHandler func(tcpConn *net.TCPConn), listenSuccessCallback func(ln net.Listener), listenFinishedCallback func()) error {
	return listenTCPAndAccept(ctx, addr, func(ln net.Listener) error {
		if listenFinishedCallback != nil {
			defer listenFinishedCallback()
		}
		if listenSuccessCallback != nil {
			listenSuccessCallback(ln)
		}
		return acceptNetConn(ln, connHandler)
	})
}

func ListenUnencryptedHTTPAndServe(ctx context.Context, addr string, httpHandler http.Handler) error {
	return listenTCPAndAccept(ctx, addr, func(ln net.Listener) error {
		return ServeUnencryptedHTTP(ctx, ln, httpHandler)
	})
}

// ServeUnencryptedHTTP serves the connections accepted from ln with
// httpHandler, over HTTP/1 or unencrypted HTTP/2, until ln is closed or ctx is
// done, and closes the server and its connections before returning.
func ServeUnencryptedHTTP(ctx context.Context, ln net.Listener, httpHandler http.Handler) error {
	server := newUnencryptedHTTPServer(ctx, httpHandler)
	defer func() {
		_ = server.Close()
	}()
	stop := context.AfterFunc(ctx, func() {
		_ = ln.Close()
	})
	defer stop()

	err := server.Serve(ln)
	if errors.IsClosedOrCanceled(err) {
		return nil
	}
	return err
}

func ListenTLSAndAccept(ctx context.Context, addr string, tlsConfig *tls.Config,
	connHandler func(conn *tls.Conn)) error {
	return listenTCPAndAccept(ctx, addr, func(ln net.Listener) error {
		return acceptNetConn(tls.NewListener(ln, tlsConfig), connHandler)
	})
}

func ListenTLSAndServe(ctx context.Context, addr string, tlsConfig *tls.Config, server *http.Server) error {
	return listenTCPAndAccept(ctx, addr, func(ln net.Listener) error {
		defer func() {
			_ = server.Close()
		}()
		return server.Serve(tls.NewListener(ln, tlsConfig))
	})
}

func ListenQUICEarlyAndServe(ctx context.Context, addr string, tlsConf *tls.Config,
	statelessResetKey *quic.StatelessResetKey, connHandler func(quicConn *quic.Conn)) error {
	conn, err := listenConfig.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return errors.WithStack(err)
	}

	tr := &quic.Transport{Conn: conn, StatelessResetKey: statelessResetKey}
	closer := &quicServerCloser{conn, tr}
	defer func() { _ = closer.Close() }()
	// https://quic-go.net/docs/quic/server/#0-rtt
	ln, err := tr.ListenEarly(tlsConf, newQUICConfig())
	if err != nil {
		return errors.WithStack(err)
	}
	// Register the closer rather than ln, so StopAllServerListeners returns
	// only after the UDP port is released.
	serverListener.Store(closer, struct{}{})
	defer serverListener.Delete(closer)

	for {
		conn, err := ln.Accept(ctx)
		if err != nil {
			if errors.IsClosedOrCanceled(err) {
				return nil
			}
			return errors.WithStack(err)
		}

		go connHandler(conn)
	}
}

// quicServerCloser shuts down a QUIC server. Closing tr closes its listener and
// abruptly terminates every connection it accepted, without sending
// CONNECTION_CLOSE to the peers. Closing conn releases the UDP port.
type quicServerCloser struct {
	conn net.PacketConn
	tr   *quic.Transport
}

func (c *quicServerCloser) Close() error {
	_ = c.tr.Close()
	return c.conn.Close()
}

func StopAllServerListeners() {
	serverListener.Range(func(key, value any) bool {
		_ = key.(io.Closer).Close()
		return true
	})
}

// acceptNetConn hands each connection accepted from ln to connHandler in a new
// goroutine. C is the connection type ln returns, such as *net.TCPConn.
func acceptNetConn[C net.Conn](ln net.Listener, connHandler func(conn C)) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return errors.WithStack(err)
		}

		go connHandler(conn.(C))
	}
}

// ConnListener is a net.Listener that accepts the connections handed to Push
// instead of ones from the network, so a server's accept loop can pass
// connections to another server that only serves listeners, such as
// http.Server.
type ConnListener struct {
	conn chan net.Conn
	// ctx is done once l is closed, either by Close or by the parent context
	// passed to NewConnListener being done.
	ctx    context.Context
	cancel context.CancelFunc
}

var _ net.Listener = (*ConnListener)(nil)

// NewConnListener returns a listener that is closed when ctx is done. Close
// must still be called to release it if ctx may never be done.
func NewConnListener(ctx context.Context) *ConnListener {
	ctx, cancel := context.WithCancel(ctx)
	return &ConnListener{conn: make(chan net.Conn), ctx: ctx, cancel: cancel}
}

// Push blocks until conn is accepted from l, or closes conn if l is closed
// first. It reports whether conn was accepted.
func (l *ConnListener) Push(conn net.Conn) bool {
	select {
	case l.conn <- conn:
		return true
	case <-l.ctx.Done():
		_ = conn.Close()
		return false
	}
}

func (l *ConnListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conn:
		return conn, nil
	case <-l.ctx.Done():
		return nil, errors.WithStack(net.ErrClosed)
	}
}

func (l *ConnListener) Close() error {
	l.cancel()
	return nil
}

// Addr returns a placeholder because l isn't bound to an address; each
// connection reports its own addresses.
func (l *ConnListener) Addr() net.Addr {
	return connListenerAddr{}
}

type connListenerAddr struct{}

func (connListenerAddr) Network() string { return "conn" }
func (connListenerAddr) String() string  { return "conn" }
