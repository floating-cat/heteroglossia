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
	// pendingDial is the dial for a new quicConn. It is nil when no dial is in
	// progress.
	pendingDial *netutil.PendingDial[*quic.Conn]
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

// getQUICConn returns an authenticated QUIC connection. If no connection exists
// yet, or if the cached connection is closed, getQUICConn waits for a new
// connection. Only one dial runs at a time, and all callers that need a new
// connection wait for the same dial. The new connection can close before the
// caller uses it.
func (c *client) getQUICConn(ctx context.Context) (*quic.Conn, error) {
	// Do not start a dial for a caller that cannot use the result.
	if ctx.Err() != nil {
		return nil, errors.WithStack(context.Cause(ctx))
	}
	c.quicConnMutex.Lock()
	if c.quicConn != nil && c.quicConn.Context().Err() == nil {
		conn := c.quicConn
		c.quicConnMutex.Unlock()
		return conn, nil
	}
	pendingDial := c.pendingDial
	if pendingDial == nil {
		pendingDial = netutil.NewPendingDial[*quic.Conn]()
		c.pendingDial = pendingDial
		// Other callers also wait for this dial, so the dial must not stop
		// when the ctx of one caller is done.
		go c.dial(context.WithoutCancel(ctx), pendingDial)
	}
	c.quicConnMutex.Unlock()

	// Do not check again whether the new connection is closed. If it is
	// closed, the caller gets the error when it opens a stream. A check here
	// would dial again and again if the server closes each new connection
	// immediately after the handshake. For example, the server closes the
	// connection when the auth hash is incorrect. With 0-RTT, the server reads
	// the auth command before the handshake completes. Thus, the close can
	// arrive immediately after the handshake, and the dial can return before
	// the client receives the close. The client keeps its session ticket, so
	// the next dial also uses 0-RTT and fails in the same way. The ctx of most
	// callers has no deadline, so nothing would stop the loop.
	return pendingDial.Wait(ctx)
}

// dial dials a new QUIC connection for getQUICConn. Then it gives the result to
// pendingDial.
func (c *client) dial(ctx context.Context, pendingDial *netutil.PendingDial[*quic.Conn]) {
	conn, err := c.newQUICConn(ctx)
	c.quicConnMutex.Lock()
	if err == nil {
		c.quicConn = conn
	}
	c.pendingDial = nil
	c.quicConnMutex.Unlock()
	pendingDial.Finish(conn, err)
}

func (c *client) newQUICConn(ctx context.Context) (*quic.Conn, error) {
	conn, err := netutil.DialQUICEarly(ctx, c.serverHostWithPort, c.tlsConfig)
	if err != nil {
		return nil, errors.Newf("fail to connect to the server %v: %w", c.serverHostWithPort, err)
	}
	err = c.authenticate(ctx, conn)
	if err != nil {
		_ = conn.CloseWithError(connCloseErrCode, connCloseErrDesc)
		return nil, err
	}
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

	// Do not wait for ctx here. dial gives a ctx that has no cancel. The
	// handshake timeout of the QUIC config closes conn if the handshake does
	// not complete. Thus, this wait always stops.
	select {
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
