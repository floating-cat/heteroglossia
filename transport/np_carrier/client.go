package np_carrier

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/transport"
	httpproxy "github.com/floating-cat/heteroglossia/transport/http"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/floating-cat/heteroglossia/util/tlsutil"
)

type client struct {
	serverHostWithPort string
	basicAuthToken     string
	tlsConfig          *tls.Config
	transport          *http.Transport

	// NaiveProxy multiplexes each CONNECT tunnel over a single HTTP/2
	// connection, so getConn builds clientConn once. Then it uses clientConn
	// again until clientConn cannot take new requests.
	clientConn      *clientConn
	clientConnMutex sync.Mutex
}

var _ transport.Client = (*client)(nil)

type clientConn struct {
	clientConn *http.ClientConn
	localAddr  net.Addr
	remoteAddr net.Addr
	// padding reports whether the latest CONNECT response from the server
	// supports padding.
	padding atomic.Bool
}

// dialedConnKey is the context key that getConn uses to give its dialed TLS
// connection to the DialTLSContext of the transport.
type dialedConnKey struct{}

func NewClient(proxyNode *conf.ProxyNode, tlsKeyLog bool) (transport.Client, error) {
	tlsConfig, err := tlsutil.NewClientConfig(proxyNode.Host, proxyNode.TLSCustomCertFile, tlsKeyLog, false)
	if err != nil {
		return nil, err
	}

	tr := netutil.NewHTTPTransport()
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	tr.Protocols = protocols
	tr.DialTLSContext = func(ctx context.Context, network string, addr string) (net.Conn, error) {
		tlsConn, ok := ctx.Value(dialedConnKey{}).(*tls.Conn)
		if !ok {
			return nil, errors.New("no dialed connection to the server")
		}
		return tlsConn, nil
	}
	return &client{
		serverHostWithPort: netutil.JoinHostPort(proxyNode.Host, proxyNode.TLSPort),
		basicAuthToken:     httpproxy.BasicAuthPrefix + toBasicAuthToken(proxyNode.Password),
		tlsConfig:          tlsConfig,
		transport:          tr,
	}, nil
}

func (c *client) DialTCP(ctx context.Context, addr *transport.SocketAddr) (net.Conn, error) {
	clientConn, err := c.getConn(ctx)
	if err != nil {
		return nil, err
	}

	host := addr.String()
	pipeReader, pipeWriter := io.Pipe()
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: host},
		Host:   host,
		Header: make(http.Header),
		Body:   pipeReader,
	}
	req = req.WithContext(ctx)
	req.Header.Set(httpproxy.ProxyAuthHeaderKey, c.basicAuthToken)
	req.Header.Set(paddingHeaderKey, generatePaddingHeader(true))

	// The first CONNECT request to a server cannot use "Fast Open" to send
	// payload before response, because the server's padding capability has not
	// been determined from the first response, and it's unknown whether to
	// send padded or unpadded payload for "Fast Open".
	// https://github.com/klzgrad/naiveproxy#opt-in-of-padding-protocol
	// Use "Fast Open" only if the server supports padding. Do not use it if the
	// server does not support padding, or if its padding support is not known.
	if clientConn.padding.Load() {
		return clientConn.fastOpen(req, host, pipeWriter), nil
	}

	respBody, padding, err := clientConn.connect(req, host)
	if err != nil {
		_ = pipeWriter.Close()
		return nil, err
	}
	closeFunc := func() error {
		err := respBody.Close()
		_ = pipeWriter.Close()
		return err
	}
	return newConn(respBody, pipeWriter, padding,
		closeFunc, pipeWriter.Close, clientConn.localAddr, clientConn.remoteAddr), nil
}

// fastOpen returns a conn immediately and does not wait for the CONNECT
// response. Thus, the payload goes immediately after the request, not one round
// trip later.
func (c *clientConn) fastOpen(req *http.Request, host string, pipeWriter *io.PipeWriter) net.Conn {
	// Cancel the request if the caller closes the returned conn before the
	// response arrives.
	ctx, cancel := context.WithCancel(req.Context())
	req = req.WithContext(ctx)
	body := &pendingBody{done: make(chan struct{})}
	go func() {
		defer close(body.done)
		respBody, _, err := c.connect(req, host)
		body.rc, body.err = respBody, err
	}()

	closeFunc := func() error {
		cancel()
		err := body.Close()
		_ = pipeWriter.Close()
		return err
	}
	return newConn(body, pipeWriter, true, closeFunc, pipeWriter.Close, c.localAddr, c.remoteAddr)
}

// connect sends the CONNECT request and waits for its response.
func (c *clientConn) connect(req *http.Request, host string) (io.ReadCloser, bool, error) {
	resp, err := c.clientConn.RoundTrip(req)
	if err != nil {
		return nil, false, errors.Newf("CONNECT request to %v failed: %w", host, err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, false, errors.Newf("server returned unexpected status %v for %v", resp.StatusCode, host)
	}

	// NaiveProxy servers and clients determines whether the counterpart is
	// capable of this padding protocol by the presence of the padding header
	// in the CONNECT request and response respectively. The padding protocol
	// is enabled only if the padding header exists.
	// https://github.com/klzgrad/naiveproxy#opt-in-of-padding-protocol
	padding := resp.Header.Get(paddingHeaderKey) != ""
	c.padding.Store(padding)
	return resp.Body, padding, nil
}

// getConn returns a live HTTP/2 connection to the NaiveProxy server. It dials a
// new connection if there is no cached connection, or if the cached connection
// cannot take more requests. It reserves a request slot on the connection. The
// caller must use this slot with RoundTrip, or return it with Release.
func (c *client) getConn(ctx context.Context) (*clientConn, error) {
	c.clientConnMutex.Lock()
	defer c.clientConnMutex.Unlock()
	// Do not only check Available(). Reserve a slot, so that no other caller
	// can take it before the RoundTrip of this caller starts.
	if c.clientConn != nil && c.clientConn.clientConn.Reserve() == nil {
		return c.clientConn, nil
	}
	c.clientConn = nil

	tlsConn, err := netutil.DialTLS(ctx, c.serverHostWithPort, c.tlsConfig)
	if err != nil {
		return nil, errors.Newf("fail to connect to the server %v: %w", c.serverHostWithPort, err)
	}
	err = netutil.HandshakeTLS(ctx, tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return nil, errors.Newf("fail to complete the TLS handshake with the server %v: %w", c.serverHostWithPort, err)
	}
	// If the TLS handshake does not negotiate "h2", the transport uses
	// HTTP/1.1. NaiveProxy does not use HTTP/1.1.
	if tlsConn.ConnectionState().NegotiatedProtocol != "h2" {
		_ = tlsConn.Close()
		return nil, errors.Newf("server %v didn't negotiate HTTP/2", c.serverHostWithPort)
	}

	dialedCtx := context.WithValue(ctx, dialedConnKey{}, tlsConn)
	conn, err := c.transport.NewClientConn(dialedCtx, "https", c.serverHostWithPort)
	if err != nil {
		_ = tlsConn.Close()
		return nil, errors.WithStack(err)
	}
	err = conn.Reserve()
	if err != nil {
		_ = conn.Close()
		return nil, errors.WithStack(err)
	}

	c.clientConn = &clientConn{
		clientConn: conn,
		localAddr:  tlsConn.LocalAddr(),
		remoteAddr: tlsConn.RemoteAddr(),
	}
	return c.clientConn, nil
}

// pendingBody is the body of a CONNECT response that may not have arrived yet.
type pendingBody struct {
	done chan struct{}
	rc   io.ReadCloser
	err  error
}

func (pb *pendingBody) Read(p []byte) (n int, err error) {
	<-pb.done
	if pb.err != nil {
		return 0, pb.err
	}
	return pb.rc.Read(p)
}

func (pb *pendingBody) Close() error {
	<-pb.done
	if pb.rc == nil {
		return nil
	}
	return pb.rc.Close()
}
