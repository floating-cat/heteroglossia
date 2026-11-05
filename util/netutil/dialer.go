package netutil

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/quic-go/quic-go"
)

var (
	dialer    = net.Dialer{Timeout: dialerTimeout, KeepAliveConfig: keepAliveConfig}
	tlsDialer = net.Dialer{Timeout: dialerWithHandshakeTimeout, KeepAliveConfig: keepAliveConfig}
)

func dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return errors.WithStack2(dialer.DialContext(ctx, network, addr))
}

func DialTCP(ctx context.Context, addr string) (*net.TCPConn, error) {
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return conn.(*net.TCPConn), nil
}

// DialTLSWithHandshake dials addr and completes the TLS handshake.
func DialTLSWithHandshake(ctx context.Context, addr string, tlsConfig *tls.Config) (*tls.Conn, error) {
	dialer := tls.Dialer{NetDialer: &tlsDialer, Config: tlsConfig}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return conn.(*tls.Conn), nil
}

// DialQUICEarly dials a QUIC connection with 0-RTT support.
// https://quic-go.net/docs/quic/client/#0-rtt
func DialQUICEarly(ctx context.Context, addr string, tlsConf *tls.Config) (*quic.Conn, error) {
	return errors.WithStack2(quic.DialAddrEarly(ctx, addr, tlsConf, newQUICConfig()))
}

// PendingDial is a dial that is in progress. All callers that need a new
// connection wait for the same dial. If the server is unreachable, all of these
// callers fail together after the timeout of one dial. They do not fail one
// after another.
type PendingDial[C any] struct {
	done chan struct{}
	conn C
	err  error
}

func NewPendingDial[C any]() *PendingDial[C] {
	return &PendingDial[C]{done: make(chan struct{})}
}

// Finish gives the result of the dial to the callers that wait for it.
func (d *PendingDial[C]) Finish(conn C, err error) {
	d.conn, d.err = conn, err
	close(d.done)
}

// Wait waits until the dial finishes, and then returns the result of the dial.
// If ctx is done first, Wait returns the cause of ctx.
func (d *PendingDial[C]) Wait(ctx context.Context) (C, error) {
	select {
	case <-d.done:
		return d.conn, d.err
	case <-ctx.Done():
		var zero C
		return zero, errors.WithStack(context.Cause(ctx))
	}
}
