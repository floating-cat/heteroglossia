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

// ServeListener serves the connections accepted from ln until ln is closed,
// and closes them before returning. They must be TLS connections that are
// either *tls.Conn or have finished their handshakes and expose
// ConnectionState like *tls.Conn, so ALPN still picks HTTP/2.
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
	// NaiveProxy speaks HTTP/2, but a real web server answers HTTP/1.1 too, so
	// HTTP/1.1 is accepted as well and always gets the fallback site.
	if r.ProtoMajor != 2 ||
		r.Method != http.MethodConnect || !httpproxy.HasValidProxyAuth(r, s.authToken) {
		s.fallbackHTTPServer.ServeRequest(w, r, cmp.Or(r.URL.Host, r.Host), "NaiveProxy carrier")
		return
	}

	// similar logic to transport/http/server/Serve
	targetAddr, err := transport.ParseSocketAddr(r.URL.Host, true, 0)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}

	// The padding protocol is opt-in: it's enabled only if the client sends the
	// "Padding" header, and the client in turn enables it only if the response
	// has one.
	padding := r.Header.Get(paddingHeaderKey) != ""
	if padding {
		w.Header().Set(paddingHeaderKey, generatePaddingHeader(false))
	}
	// Enable "Fast Open" to send OK status before the upstream TCP/UDP
	// connection is fully established.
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

// serverConn is the server side of a CONNECT stream. A handler can't
// half-close an HTTP/2 stream, so CloseWrite ends the whole stream once the
// target finishes sending. It stops the read side early and reports io.EOF.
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
