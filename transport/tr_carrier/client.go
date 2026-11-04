package tr_carrier

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/floating-cat/heteroglossia/util/tlsutil"
)

type client struct {
	serverHostWithPort string
	passwordHash       [56]byte
	tlsConfig          *tls.Config
}

var _ transport.Client = (*client)(nil)

func NewClient(proxyNode *conf.ProxyNode, tlsKeyLog bool) (transport.Client, error) {
	tlsConfig, err := tlsutil.TLSClientConfig(proxyNode.Host, proxyNode.TLSCustomCertFile, tlsKeyLog, false)
	if err != nil {
		return nil, err
	}
	return &client{
		netutil.JoinHostPort(proxyNode.Host, proxyNode.TLSPort),
		toTrojanPasswordHash(proxyNode.Password),
		tlsConfig,
	}, nil
}

func (c *client) DialTCP(ctx context.Context, addr *transport.SocketAddress) (net.Conn, error) {
	tlsConn, err := netutil.DialTLS(ctx, c.serverHostWithPort, c.tlsConfig)
	if err != nil {
		return nil, errors.Newf("fail to connect to the server %v: %.0w", c.serverHostWithPort, err)
	}
	// Finish the handshake here with a timeout instead of leaving it to the
	// first read or write, which has none.
	err = netutil.HandshakeTLS(ctx, tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return nil, errors.Newf("fail to complete the TLS handshake with the server %v: %.0w", c.serverHostWithPort, err)
	}
	return newClientConn(tlsConn, addr, c.passwordHash), nil
}
