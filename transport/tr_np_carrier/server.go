package tr_np_carrier

import (
	"bytes"
	"context"
	"crypto/tls"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/fallback_http"
	"github.com/floating-cat/heteroglossia/transport/np_carrier"
	"github.com/floating-cat/heteroglossia/transport/tr_carrier"
	"github.com/floating-cat/heteroglossia/util/contextutil"
	"github.com/floating-cat/heteroglossia/util/ioutil"
	"github.com/floating-cat/heteroglossia/util/log"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/floating-cat/heteroglossia/util/tlsutil"
)

// server serves Trojan and NaiveProxy on the same TLS port. After the TLS
// handshake, it peeks at the first bytes of each connection. If a connection
// starts with the Trojan password hash, it goes to the Trojan server. All other
// connections go to the NaiveProxy server. The NaiveProxy server serves the
// fallback site to all requests except authenticated HTTP/2 CONNECT requests.
type server struct {
	listenHostWithPort string
	host               string
	tlsCertKeyPair     *conf.TLSCertKeyPair

	trojan     *tr_carrier.Server
	naiveproxy *np_carrier.Server
}

var _ transport.Server = (*server)(nil)

func NewServer(hg *conf.Hg, targetClient transport.Client, fallbackHTTPServer *fallback_http.Server) transport.Server {
	return &server{
		netutil.JoinHostPort(hg.ListenHost, hg.TLSPort),
		hg.Host,
		hg.TLSCertKeyPair,
		tr_carrier.NewServer(hg, targetClient, fallbackHTTPServer),
		np_carrier.NewServer(hg, targetClient, fallbackHTTPServer),
	}
}

func (s *server) ListenAndServe(ctx context.Context) error {
	tlsConfig, err := tlsutil.ServerConfig(s.host, s.tlsCertKeyPair, false)
	if err != nil {
		return err
	}

	// net/http serves listeners, not single connections, so serve gives the
	// NaiveProxy server its connections through naiveproxyLn.
	naiveproxyLn := netutil.NewConnListener(ctx)
	defer func() { _ = naiveproxyLn.Close() }()
	go func() {
		err := s.naiveproxy.ServeListener(ctx, naiveproxyLn)
		if err != nil {
			log.Fatal("fail to serve the NaiveProxy server", err)
		}
	}()

	return netutil.ListenTLSAndAccept(ctx, s.listenHostWithPort, tlsConfig, func(conn *tls.Conn) {
		err := s.serve(ctx, conn, naiveproxyLn)
		if err != nil && ctx.Err() == nil {
			log.InfoWithError("fail to handle a connection", err)
		}
	})
}

// serve gives conn to the Trojan carrier if the first few bytes match the
// Trojan protocol. If not, serve gives conn to the NaiveProxy server.
func (s *server) serve(ctx context.Context, conn *tls.Conn, naiveproxyLn *netutil.ConnListener) error {
	bufReader := ioutil.GetBufioReader(conn)
	defer ioutil.PutBufioReader(bufReader)

	netutil.SetPreambleDeadline(conn)
	isTrojan, err := s.trojan.HasPasswordHash(bufReader)
	if err != nil {
		tlsutil.RespondIfPlainHTTP(err)
		_ = conn.Close()
		return err
	}
	if isTrojan {
		ctx = contextutil.WithSourceAndInboundValues(ctx, conn.RemoteAddr().String(), "Trojan carrier")
		err = s.trojan.ServeAuthenticated(ctx, bufReader, conn)
		_ = conn.Close()
		return err
	}

	netutil.ClearDeadline(conn)
	// The NaiveProxy server continues to read conn after bufReader returns to
	// the pool, so give the server a copy of the buffered bytes.
	unreadBs := bytes.Clone(ioutil.BufferedBytes(bufReader))
	naiveproxyLn.Push(ioutil.NewBytesReadPreloadTLSConn(unreadBs, conn))
	return nil
}
