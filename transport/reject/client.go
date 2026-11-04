package reject

import (
	"context"
	"net"

	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/util/errors"
)

type client struct{}

var Client transport.Client = new(client)

var rejectedErr = errors.New("rejected")

func (*client) DialTCP(_ context.Context, _ *transport.SocketAddr) (net.Conn, error) {
	return nil, rejectedErr
}
