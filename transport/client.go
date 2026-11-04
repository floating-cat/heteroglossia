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
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		addrStr, err := parseSocketAddrFromNetworkAddr(ctx, network, addr)
		if err != nil {
			return nil, err
		}

		ctx = contextutil.WithSourceAndInboundValues(ctx, "hg binary itself (e.g., binary/rule file updates)", "internal HTTP Client")
		return client.DialTCP(ctx, addrStr)
	}
	return netutil.NewHTTPClient(tr)
}
