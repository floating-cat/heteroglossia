package sq_carrier

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"sync"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/socks"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/log"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/floating-cat/heteroglossia/util/tlsutil"
	pool "github.com/libp2p/go-buffer-pool"
	"github.com/quic-go/quic-go"
)

type client struct {
	serverHostWithPort string
	authCmdBytes       []byte
	tlsConfig          *tls.Config

	// quicConn caches the shared QUIC connection. SunnyQUIC multiplexes each
	// TCP proxy request as a separate stream over a single authenticated
	// connection. getQUICConn dials this connection only when a request needs
	// it, and then uses it again.
	quicConn      *quic.Conn
	quicConnMutex sync.Mutex
}

var _ transport.Client = (*client)(nil)

func NewClient(proxyNode *conf.ProxyNode, tlsKeyLog bool) (transport.Client, error) {
	tlsConfig, err := tlsutil.NewClientConfig(proxyNode.Host, proxyNode.TLSCustomCertFile, tlsKeyLog, true)
	if err != nil {
		return nil, err
	}
	authHash := toSunnyQUICAuthHash(proxyNode.Password)
	return &client{
		serverHostWithPort: netutil.JoinHostPort(proxyNode.Host, proxyNode.QUICPort),
		authCmdBytes:       append([]byte{authCommand}, authHash[:]...),
		tlsConfig:          tlsConfig,
	}, nil
}

func (c *client) DialTCP(ctx context.Context, addr *transport.SocketAddr) (net.Conn, error) {
	conn, err := c.getQUICConn(ctx)
	if err != nil {
		return nil, err
	}

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	streamConn := newStreamConn(stream, conn)
	err = c.sendTCPConnectCommand(stream, addr)
	if err != nil {
		_ = streamConn.Close()
		return nil, err
	}
	return streamConn, nil
}

// getQUICConn returns a live authenticated QUIC connection. It dials a new
// connection if no connection exists yet, or if the previous connection is
// closed.
func (c *client) getQUICConn(ctx context.Context) (*quic.Conn, error) {
	c.quicConnMutex.Lock()
	defer c.quicConnMutex.Unlock()
	if c.quicConn != nil && c.quicConn.Context().Err() == nil {
		return c.quicConn, nil
	}
	c.quicConn = nil

	conn, err := netutil.DialQUICEarly(ctx, c.serverHostWithPort, c.tlsConfig)
	if err != nil {
		return nil, errors.Newf("fail to connect to the server %v: %w", c.serverHostWithPort, err)
	}
	err = c.authenticate(ctx, conn)
	if err != nil {
		_ = conn.CloseWithError(connCloseErrCode, connCloseErrDesc)
		return nil, err
	}
	c.quicConn = conn
	return conn, nil
}

// authenticate sends the authentication command over conn and waits for the
// handshake to complete. Authentication is idempotent, so it is safe to send it
// as 0-RTT data and to send it again. If the server rejects 0-RTT, the server
// discards the early data. Then authenticate sends the command again after the
// 1-RTT handshake is complete.
func (c *client) authenticate(ctx context.Context, conn *quic.Conn) error {
	var sentAs0RTT bool
	select {
	case <-conn.HandshakeComplete():
	default:
		sentAs0RTT = true
	}
	err := c.sendAuthCommand(ctx, conn)
	rtt0Rejected := errors.Is(err, quic.Err0RTTRejected)
	if err != nil && !rtt0Rejected {
		return err
	}

	select {
	case <-ctx.Done():
		return errors.Newf("a QUIC connection is canceled: %w", context.Cause(ctx))
	case <-conn.Context().Done():
		return errors.Newf("fail to handshake with the server %v: %w", c.serverHostWithPort, context.Cause(conn.Context()))
	case <-conn.HandshakeComplete():
	}

	if rtt0Rejected || (sentAs0RTT && !conn.ConnectionState().Used0RTT) {
		log.Warn("0-RTT connection rejected by the QUIC server", "server", c.serverHostWithPort)
		_, err = conn.NextConnection(ctx)
		if err != nil {
			return errors.WithStack(err)
		}
		return c.sendAuthCommand(ctx, conn)
	}
	return nil
}

func (c *client) sendAuthCommand(ctx context.Context, conn *quic.Conn) error {
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return errors.WithStack(err)
	}
	defer func() {
		stream.CancelRead(streamConnCloseErrCode)
		_ = stream.Close()
	}()

	_, err = stream.Write(c.authCmdBytes)
	return errors.WithStack(err)
}

func (c *client) sendTCPConnectCommand(stream *quic.Stream, addr *transport.SocketAddr) error {
	tcpConnectCmdBs := pool.Get(1 + socks.SOCKSLikeAddrSizeInBytes(addr))
	defer pool.Put(tcpConnectCmdBs)
	tcpConnectCmdBuf := bytes.NewBuffer(tcpConnectCmdBs[:0])
	tcpConnectCmdBuf.WriteByte(tcpConnectCommand)
	socks.WriteSOCKSLikeAddr(tcpConnectCmdBuf, addr)
	_, err := tcpConnectCmdBuf.WriteTo(stream)
	return errors.WithStack(err)
}
