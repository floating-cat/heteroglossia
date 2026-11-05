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
	// Return nil itself on error instead of a nil *net.TCPConn, which as a
	// net.Conn isn't nil.
	conn, err := netutil.DialTCP(ctx, addr.String())
	if err != nil {
		return nil, err
	}
	return conn, nil
}
