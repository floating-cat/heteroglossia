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

// serve serves conn and closes it. But if serve gives conn to the fallback
// site, the fallback site closes conn when it is done.
func (s *Server) serve(ctx context.Context, conn net.Conn) error {
	bufReader := ioutil.GetBufioReader(conn)
	defer ioutil.PutBufioReader(bufReader)

	netutil.SetPreambleDeadline(conn)
	authenticated, err := s.HasPasswordHash(bufReader)
	if err != nil {
		tlsutil.RespondIfPlainHTTP(err)
		_ = conn.Close()
		return err
	}
	if authenticated {
		err = s.ServeAuthenticated(ctx, bufReader, conn)
		_ = conn.Close()
		return err
	}

	netutil.ClearDeadline(conn)
	// The fallback site continues to read conn after bufReader returns to the
	// pool, so give the site a copy of the buffered bytes.
	unreadBs := bytes.Clone(ioutil.BufferedBytes(bufReader))
	//goland:noinspection GoResourceLeak
	s.fallbackHTTPServer.Serve(ioutil.NewBytesReadPreloadConn(unreadBs, conn), "Trojan carrier")
	return nil
}

// HasPasswordHash reports whether r starts with the Trojan password hash and a
// CRLF. It only peeks at the data, so the data stays unread.
//
// It returns false if the first line ends before the password hash and its
// CRLF. The line can end with a CRLF or with a bare LF. This makes sure that a
// client of another protocol does not wait forever while the server waits for
// bytes that the client never sends. An example is a client that sends a normal
// HTTP request.
//
// It also returns false without an error if r reaches EOF before all of the
// header-like data arrives.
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

		// Read one line, so that this server acts like a normal HTTP server. An
		// LF ends the line, with or without a CR before it. Thus, the LF must
		// be immediately after the password hash and CR. An LF at any other
		// position means that the request does not match the Trojan protocol
		// format.
		if header[i] == crlf[1] {
			return i == hashLen+1 && header[hashLen] == crlf[0] &&
				subtle.ConstantTimeCompare(header[:hashLen], s.passwordHash[:]) == 1, nil
		}
	}
	return false, nil
}

// ServeAuthenticated serves the Trojan request on conn after HasPasswordHash
// finds the password token at the start of r. The reader r reads from conn.
// Before the call, the caller must use netutil.SetPreambleDeadline on conn, so
// that the read of the request header has a time limit. After
// ServeAuthenticated reads the header, it clears this deadline.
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
	_, err = r.Discard(len(crlf))
	if err != nil {
		return errors.WithStack(err)
	}

	netutil.ClearDeadline(conn)
	unreadBs := ioutil.BufferedBytes(r)
	return transport.ForwardTCP(ctx, accessAddr, ioutil.NewBytesReadPreloadConn(unreadBs, conn), s.targetClient)
}
