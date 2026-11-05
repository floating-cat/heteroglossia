package tr_carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"net"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/fallback_http"
	"github.com/floating-cat/heteroglossia/transport/socks"
	"github.com/floating-cat/heteroglossia/util/contextutil"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/ioutil"
	"github.com/floating-cat/heteroglossia/util/log"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/floating-cat/heteroglossia/util/tlsutil"
	pool "github.com/libp2p/go-buffer-pool"
)

type Server struct {
	listenHostWithPort string
	host               string
	passwordHash       [56]byte
	tlsCertKeyPair     *conf.TLSCertKeyPair

	targetClient       transport.Client
	fallbackHTTPServer *fallback_http.Server
}

var _ transport.Server = (*Server)(nil)

func NewServer(hg *conf.Hg, targetClient transport.Client, fallbackHTTPServer *fallback_http.Server) *Server {
	return &Server{
		netutil.JoinHostPort(hg.ListenHost, hg.TLSPort),
		hg.Host,
		toTrojanPasswordHash(hg.Password),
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

	return netutil.ListenTLSAndAccept(ctx, s.listenHostWithPort, tlsConfig, func(conn *tls.Conn) {
		connCtx := contextutil.WithSourceAndInboundValues(ctx, conn.RemoteAddr().String(), "Trojan carrier")
		err := s.serve(connCtx, conn)
		if err != nil && ctx.Err() == nil {
			log.InfoWithError("fail to handle a connection", err)
		}
	})
}

// serve serves conn and closes it, unless it hands conn to the fallback site,
// which closes conn when done.
func (s *Server) serve(ctx context.Context, conn net.Conn) error {
	buf := pool.Get(ioutil.BufSize)
	defer pool.Put(buf)
	bufReader := ioutil.NewBufioReader(buf, conn)

	authenticated, err := s.HasPasswordHash(bufReader)
	if err != nil {
		tlsutil.RespondToPlainHTTP(err)
		_ = conn.Close()
		return err
	}
	if authenticated {
		err = s.ServeAuthenticated(ctx, bufReader, conn)
		_ = conn.Close()
		return err
	}

	unreadBs, err := bufReader.Peek(bufReader.Buffered())
	if err != nil {
		_ = conn.Close()
		return errors.WithStack(err)
	}
	// The fallback site keeps reading conn after buf goes back to the pool, so
	// it gets a copy of the peeked bytes.
	//goland:noinspection GoResourceLeak
	s.fallbackHTTPServer.Serve(ioutil.NewBytesReadPreloadConn(bytes.Clone(unreadBs), conn), "Trojan carrier")
	return nil
}

// HasPasswordHash reports whether r starts with the Trojan password hash
// followed by CRLF. It only peeks at the data, so the data remains unread
// afterward. It returns false if the first line ends before the password hash
// and its trailing CRLF, regardless of whether the line ends with CRLF or a
// bare LF. This prevents clients using another protocol, such as those sending
// a normal HTTP request, from being left waiting for bytes they will never
// send. It also returns false without an error if r reaches EOF before all of
// the header like data arrives.
func (s *Server) HasPasswordHash(r *bufio.Reader) (bool, error) {
	hashLen := len(s.passwordHash)
	for i := range hashLen + len(crlf) {
		header, err := r.Peek(i + 1)
		if err != nil {
			if errors.IsIoEOF(err) {
				return false, nil
			}
			return false, errors.WithStack(err)
		}

		// Read one line so our server behaves like a normal HTTP server. An LF
		// ends the line, with or without a CR before it, so an LF anywhere but
		// right after the password hash and CR means the request doesn't
		// match the Trojan protocol format.
		if header[i] == crlf[1] {
			return i == hashLen+1 && header[hashLen] == crlf[0] &&
				subtle.ConstantTimeCompare(header[:hashLen], s.passwordHash[:]) == 1, nil
		}
	}
	return false, nil
}

// ServeAuthenticated serves the Trojan request on conn after HasPasswordHash
// has found the password token at the start of r, which reads from conn.
func (s *Server) ServeAuthenticated(ctx context.Context, r *bufio.Reader, conn net.Conn) error {
	_, err := r.Discard(len(s.passwordHash) + len(crlf))
	if err != nil {
		return errors.WithStack(err)
	}

	commandType, err := ioutil.Read1(r)
	if err != nil {
		return err
	}
	if commandType != socks.ConnectionCommandConnect {
		return errors.Newf("unsupported command type %v", commandType)
	}
	accessAddr, err := socks.ReadSOCKSLikeAddr(r)
	if err != nil {
		return err
	}
	crlfBs := make([]byte, 2)
	_, err = ioutil.ReadFull(r, crlfBs)
	if err != nil {
		return errors.WithStack(err)
	}

	unreadLen := r.Buffered()
	unreadBs, err := r.Peek(unreadLen)
	if err != nil {
		return errors.WithStack(err)
	}
	return transport.ForwardTCP(ctx, accessAddr, ioutil.NewBytesReadPreloadConn(unreadBs, conn), s.targetClient)
}
