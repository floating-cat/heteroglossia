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
	// connLn hands the connections passed to Serve to an HTTP server, which
	// startOnce starts for the first one. Once that server stops, serveErr is
	// set and serveDone is closed.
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

// Serve serves the fallback site over conn, which carries unencrypted HTTP, in
// the background, and closes conn when done.
func (s *Server) Serve(conn net.Conn, inbound string) {
	s.startOnce.Do(s.start)
	// Once the site has stopped, Push closes conn instead, so log only the
	// connections the site accepts.
	if !s.connLn.Push(conn) {
		return
	}
	log.Info("routing",
		contextutil.SourceTag, conn.RemoteAddr().String(),
		contextutil.InboundTag, inbound,
		contextutil.AccessTag, "the fallback site",
		contextutil.PolicyTag, fallbackPolicy)
}

// Wait blocks until the fallback site stops, which happens once the context
// passed to NewServer is done, and returns the error it stopped with. It
// starts the site if Serve hasn't, so no later Serve can start it after Wait
// returns.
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
