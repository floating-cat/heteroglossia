package np_carrier

import (
	"cmp"
	"context"
	"io"
	"net"
	"net/http"
	"sync/atomic"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/fallback_http"
	httpproxy "github.com/floating-cat/heteroglossia/transport/http"
	"github.com/floating-cat/heteroglossia/util/contextutil"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/log"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/floating-cat/heteroglossia/util/tlsutil"
)

type Server struct {
	listenHost     string
	host           string
	port           uint16
	authToken      string
	tlsCertKeyPair *conf.TLSCertKeyPair

	targetClient       transport.Client
	fallbackHTTPServer *fallback_http.Server
}

var _ transport.Server = (*Server)(nil)

func NewServer(hg *conf.Hg, targetClient transport.Client, fallbackHTTPServer *fallback_http.Server) *Server {
	return &Server{
		hg.ListenHost,
		hg.Host,
		hg.TLSPort,
		toBasicAuthToken(hg.Password),
		hg.TLSCertKeyPair,
		targetClient,
		fallbackHTTPServer,
	}
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	tlsConfig, err := tlsutil.ServerConfig(s.host, s.tlsCertKeyPair, false)
	if err != nil {
		return err
	}
	return netutil.ListenTLSAndServe(ctx, netutil.JoinHostPort(s.listenHost, s.port), tlsConfig, s.newHTTPServer(ctx))
}

// ServeListener serves the connections that it accepts from ln until ln is
// closed. It closes these connections before it returns. Each connection must
// be a TLS connection: either a *tls.Conn, or a connection that finished its
// handshake and has a ConnectionState method like *tls.Conn. This makes sure
// that ALPN still selects HTTP/2.
func (s *Server) ServeListener(ctx context.Context, ln net.Listener) error {
	server := s.newHTTPServer(ctx)
	defer func() {
		_ = server.Close()
	}()
	err := server.Serve(ln)
	if errors.IsClosedOrCanceled(err) {
		return nil
	}
	return errors.WithStack(err)
}

func (s *Server) newHTTPServer(ctx context.Context) *http.Server {
	return netutil.NewHTTPServer(ctx,
		func(ctx context.Context, c net.Conn) context.Context {
			return contextutil.WithSourceAndInboundValues(ctx, c.RemoteAddr().String(), "NaiveProxy carrier")
		},
		http.HandlerFunc(s.handle))
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	// NaiveProxy uses HTTP/2, but a real web server also replies to HTTP/1.1.
	// For this reason, the server also accepts HTTP/1.1, and it always serves
	// the fallback site over HTTP/1.1.
	if r.ProtoMajor != 2 ||
		r.Method != http.MethodConnect || !httpproxy.HasValidProxyAuth(r, s.authToken) {
		s.fallbackHTTPServer.ServeRequest(w, r, cmp.Or(r.URL.Host, r.Host), "NaiveProxy carrier")
		return
	}

	// This logic is similar to Server.Serve in transport/http/server.go.
	targetAddr, err := transport.ParseSocketAddr(r.URL.Host, true, 0)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}

	// The padding protocol is opt-in. The server enables it only if the client
	// sends the "Padding" header. Then the client enables it only if the
	// response also has this header.
	padding := r.Header.Get(paddingHeaderKey) != ""
	if padding {
		w.Header().Set(paddingHeaderKey, generatePaddingHeader(false))
	}
	// Enable "Fast Open" to send the OK status before the upstream TCP/UDP
	// connection is complete.
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	err = rc.Flush()
	if err != nil {
		log.InfoWithError("fail to flush the OK response", err)
		return
	}

	conn := &serverConn{conn: newConn(r.Body, &flushWriter{w, rc}, padding, r.Body.Close, r.Body.Close,
		tcpStringAddr{netutil.JoinHostPort(s.host, s.port)}, tcpStringAddr{r.RemoteAddr},
	)}
	err = transport.ForwardTCP(r.Context(), targetAddr, conn, s.targetClient)
	if err != nil && !errors.IsIoEOF(err) {
		log.InfoWithError("fail to forward the connection", err)
	}
}

// serverConn is the server side of a CONNECT stream. A handler cannot
// half-close an HTTP/2 stream, so CloseWrite ends the whole stream after the
// target sends all of its data. CloseWrite also stops the read side early, so
// Read reports io.EOF.
type serverConn struct {
	*conn
	writeClosed atomic.Bool
}

func (c *serverConn) Read(p []byte) (int, error) {
	n, err := c.conn.Read(p)
	if err != nil && c.writeClosed.Load() {
		err = io.EOF
	}
	return n, err
}

func (c *serverConn) CloseWrite() error {
	c.writeClosed.Store(true)
	return c.conn.CloseWrite()
}
