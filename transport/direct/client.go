package direct

import (
	"context"
	"net"

	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/util/netutil"
)

type client struct{}

var Client transport.Client = new(client)

func (*client) DialTCP(ctx context.Context, addr *transport.SocketAddr) (net.Conn, error) {
	// If an error occurs, return nil itself instead of a nil *net.TCPConn. A
	// nil *net.TCPConn is not nil as a net.Conn.
	conn, err := netutil.DialTCP(ctx, addr.String())
	if err != nil {
		return nil, err
	}
	return conn, nil
}
