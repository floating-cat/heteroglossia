package fallback_http

import (
	"context"
	"net"
	"net/http"
	"sync"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/util/contextutil"
	"github.com/floating-cat/heteroglossia/util/log"
	"github.com/floating-cat/heteroglossia/util/netutil"
)

type Server struct {
	ctx         context.Context
	httpHandler http.Handler
	// connLn gives the connections from Serve to an HTTP server. startOnce
	// starts this server for the first connection. After the server stops,
	// start sets serveErr and closes serveDone.
	connLn    *netutil.ConnListener
	startOnce sync.Once
	serveDone chan struct{}
	serveErr  error
}

// NewServer returns the server of the fallback site.
func NewServer(ctx context.Context, hg *conf.Hg) *Server {
	var httpHandler http.Handler
	if hg.TLSBadAuthFallbackSiteDir != "" {
		httpHandler = http.FileServer(http.Dir(hg.TLSBadAuthFallbackSiteDir))
	} else {
		httpHandler = http.NotFoundHandler()
	}
	return &Server{ctx: ctx, httpHandler: httpHandler}
}

const fallbackPolicy = "fallback (e.g., wrong protocol or auth)"

// Serve serves the fallback site over conn in the background, and closes conn
// when it is done. conn carries unencrypted HTTP.
func (s *Server) Serve(conn net.Conn, inbound string) {
	s.startOnce.Do(s.start)
	// After the site stops, Push closes conn instead, so log only the
	// connections that the site accepts.
	if !s.connLn.Push(conn) {
		return
	}
	log.Info("routing",
		contextutil.SourceTag, conn.RemoteAddr().String(),
		contextutil.InboundTag, inbound,
		contextutil.AccessTag, "the fallback site",
		contextutil.PolicyTag, fallbackPolicy)
}

// Wait blocks until the fallback site stops, and then returns the error that
// the site stopped with. The site stops when the context passed to NewServer is
// done. If Serve did not start the site, Wait starts it, so a later Serve call
// cannot start the site after Wait returns.
func (s *Server) Wait() error {
	s.startOnce.Do(s.start)
	<-s.serveDone
	return s.serveErr
}

func (s *Server) start() {
	s.connLn = netutil.NewConnListener(s.ctx)
	s.serveDone = make(chan struct{})
	go func() {
		defer close(s.serveDone)
		s.serveErr = netutil.ServeUnencryptedHTTP(s.ctx, s.connLn, s.httpHandler)
		if s.serveErr != nil {
			log.Error("fail to serve the fallback site", s.serveErr)
		}
	}()
}

func (s *Server) ServeRequest(w http.ResponseWriter, r *http.Request, targetAddr string, inbound string) {
	log.Info("routing",
		contextutil.SourceTag, r.RemoteAddr,
		contextutil.InboundTag, inbound,
		contextutil.AccessTag, targetAddr, contextutil.PolicyTag, fallbackPolicy)
	s.httpHandler.ServeHTTP(w, r)
}
