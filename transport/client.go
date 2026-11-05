package transport

import (
	"context"
	"net"
	"net/http"

	"github.com/floating-cat/heteroglossia/util/contextutil"
	"github.com/floating-cat/heteroglossia/util/netutil"
)

type Client interface {
	DialTCP(ctx context.Context, addr *SocketAddr) (net.Conn, error)
}

func NewRoutedHTTPClient(client Client) *http.Client {
	tr := netutil.NewHTTPTransport()
	tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		// net/http always passes a host with a numeric port.
		socketAddr, err := ParseSocketAddr(addr, true, 0)
		if err != nil {
			return nil, err
		}

		ctx = contextutil.WithSourceAndInboundValues(ctx, "hg binary itself (e.g., binary/rule file updates)", "internal HTTP Client")
		return client.DialTCP(ctx, socketAddr)
	}
	return netutil.NewHTTPClient(tr)
}
