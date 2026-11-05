package ss_carrier

import (
	"context"
	"net"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/util/contextutil"
	"github.com/floating-cat/heteroglossia/util/log"
	"github.com/floating-cat/heteroglossia/util/netutil"
)

type server struct {
	listenHostWithPort string
	preSharedKey       []byte
	aeadOverhead       int
	// '[16]byte' can work here. But this code uses string, because a later
	// version may support "2022-blake3-aes-256-gcm", which uses '[32]byte'.
	saltPool *saltPool[string]

	targetClient transport.Client
}

var _ transport.Server = (*server)(nil)

func NewServer(hg *conf.Hg, targetClient transport.Client) transport.Server {
	return &server{
		netutil.JoinHostPort(hg.ListenHost, *hg.TCPPort),
		toShadowsocksSharedKey(hg.Password),
		gcmTagOverhead,
		newSaltPool[string](),
		targetClient,
	}
}

func (s *server) ListenAndServe(ctx context.Context) error {
	return netutil.ListenTCPAndServe(ctx, s.listenHostWithPort, func(conn *net.TCPConn) {
		connCtx := contextutil.WithSourceAndInboundValues(ctx, conn.RemoteAddr().String(), "Shadowsocks carrier")
		err := s.serve(connCtx, conn)
		_ = conn.Close()
		if err != nil && ctx.Err() == nil {
			log.InfoWithError("fail to handle a connection", err)
		}
	})
}

func (s *server) serve(ctx context.Context, conn *net.TCPConn) error {
	//goland:noinspection GoResourceLeak
	serverConn := newServerConn(conn, s.preSharedKey, s.aeadOverhead, s.saltPool)
	netutil.SetPreambleDeadline(conn)
	// Read the first payload of the client to find the access address for
	// 'targetClient'.
	err := serverConn.readClientFirstPayload()
	if err != nil {
		return err
	}
	netutil.ClearDeadline(conn)
	return transport.ForwardTCP(ctx, serverConn.accessAddr, serverConn, s.targetClient)
}
