package testutil

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/fallback_http"
	"github.com/floating-cat/heteroglossia/util/ioutil"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/floating-cat/heteroglossia/util/randutil"
	"github.com/floating-cat/heteroglossia/util/tlsutil"
	"github.com/shoenig/test/must"
)

type newClientFunc func(proxyNode *conf.ProxyNode) (transport.Client, error)
type newServerFunc func(hg *conf.Hg, targetClient transport.Client, fallbackHTTPServer *fallback_http.Server) transport.Server

func TestClientServerConnection(t *testing.T, newClient newClientFunc, newServer newServerFunc) {
	t.Helper()
	hg := startTestServer(t, newServer)
	client, err := newClient(toProxyNode(hg))
	must.NoError(t, err)

	targetServer := startHTTPServer()
	defer targetServer.Close()
	httpClient := transport.NewRoutedHTTPClient(client)
	testRequestSuccess(t, httpClient, targetServer.URL)
}

// TestServerSpeaksFirst checks that the client reads data from the target
// before sending anything, as required by server-speaks-first protocols such
// as MySQL and SMTP.
func TestServerSpeaksFirst(t *testing.T, newClient newClientFunc, newServer newServerFunc) {
	t.Helper()
	hg := startTestServer(t, newServer)
	client, err := newClient(toProxyNode(hg))
	must.NoError(t, err)
	// sleep briefly for the server to start up
	time.Sleep(20 * time.Millisecond)

	// Dial twice, because some clients set up later connections differently,
	// e.g., np_carrier's uses "Fast Open" once it knows the server supports
	// padding.
	for range 2 {
		const greeting = "220 ready\r\n"
		targetAddr := startTCPStringServer(t, greeting)
		conn, err := client.DialTCP(t.Context(), targetAddr)
		must.NoError(t, err)
		defer func(conn net.Conn) {
			_ = conn.Close()
		}(conn)
		must.EqOp(t, greeting, string(readAll(t, conn)))
	}
}

// TestClientWritesAfterFirstWriteDelay checks that data the client writes
// after netutil.FirstWriteDelay, when the first request has already been sent
// without any payload, still reaches the target intact.
func TestClientWritesAfterFirstWriteDelay(t *testing.T, newClient newClientFunc, newServer newServerFunc) {
	t.Helper()
	hg := startTestServer(t, newServer)
	client, err := newClient(toProxyNode(hg))
	must.NoError(t, err)

	targetAddr := startTCPEchoServer(t)
	// sleep briefly for the server to start up
	time.Sleep(20 * time.Millisecond)
	conn, err := client.DialTCP(t.Context(), targetAddr)
	must.NoError(t, err)
	defer func() {
		_ = conn.Close()
	}()
	time.Sleep(2 * netutil.FirstWriteDelay)

	// Larger than a Shadowsocks chunk, so the payload spans several of them.
	payload := make([]byte, 200_000)
	randutil.Fill(payload)
	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		if err == nil {
			err = ioutil.CloseWrite(conn)
		}
		writeErr <- err
	}()
	received := readAll(t, conn)
	must.NoError(t, <-writeErr)
	must.True(t, bytes.Equal(payload, received))
}

// readAll reads conn until EOF, and fails the test if that takes longer than
// Timeout.
func readAll(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	type result struct {
		bs  []byte
		err error
	}
	received := make(chan result, 1)
	go func() {
		bs, err := io.ReadAll(conn)
		received <- result{bs, err}
	}()

	select {
	case r := <-received:
		must.NoError(t, r.err)
		return r.bs
	case <-time.After(Timeout):
		t.Fatal("timed out waiting for the data")
		return nil
	}
}

// TestServerServesFallbackWithWrongProtocol A request with invalid protocols
// should be served the fallback site as if the server were a normal HTTPS
// server.
func TestServerServesFallbackWithWrongProtocol(t *testing.T, newServer newServerFunc) {
	t.Helper()
	hg := startTestServer(t, newServer)
	addr := "https://" + netutil.JoinHostPort(hg.Host, hg.TLSPort)

	tlsConfig, err := tlsutil.NewClientConfig(hg.Host, hg.TLSCertKeyPair.CertFile, false, false)
	must.NoError(t, err)
	tr := netutil.NewHTTPTransport()
	tr.TLSClientConfig = tlsConfig
	httpClient := netutil.NewHTTPClient(tr)

	testRequestSuccess(t, httpClient, addr)
}

// TestServerRejectsPlainHTTP A plain HTTP request sent to the TLS port should
// get the 400 response that net/http's HTTPS server sends, as if the server
// were a normal HTTPS server.
func TestServerRejectsPlainHTTP(t *testing.T, newServer newServerFunc) {
	t.Helper()
	hg := startTestServer(t, newServer)
	addr := "http://" + netutil.JoinHostPort(hg.Host, hg.TLSPort)

	resp := testRequest(t, netutil.NewHTTPClient(netutil.NewHTTPTransport()), addr)
	defer func() {
		_ = resp.Body.Close()
	}()

	must.EqOp(t, http.StatusBadRequest, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	must.NoError(t, err)
	must.EqOp(t, "Client sent an HTTP request to an HTTPS server.\n", string(body))
}

// ServeFunc serves a single proxy connection.
type ServeFunc func(ctx context.Context, conn net.Conn) error

// TestHTTPSOCKSServer checks that the proxy server created by newServeFunc,
// which speaks the protocol of proxyScheme, forwards a request only when the
// client sends the authentication info the server requires.
func TestHTTPSOCKSServer(t *testing.T, proxyScheme string,
	newServeFunc func(userPassword *transport.UserPassword) ServeFunc) {
	t.Helper()
	httpServer := startHTTPServer()
	defer httpServer.Close()
	// An HTTP proxy server forwards a request to the HTTP server, but
	// tunnels a request to an HTTPS server after a CONNECT request.
	httpsServer := startHTTPSServer()
	defer httpsServer.Close()

	emptyUserPassword := &transport.UserPassword{}
	userPassword := &transport.UserPassword{Username: "username", Password: "password"}
	user := url.UserPassword("username", "password")
	wrongUser := url.UserPassword("username", "password1")
	tests := []struct {
		name               string
		serverUserPassword *transport.UserPassword
		clientUserInfo     *url.Userinfo
		targetServer       *httptest.Server
		// socksErr is the error a SOCKS5 client gets when the server rejects
		// it, and is empty when the server accepts it. An HTTP client gets a
		// 407 response instead.
		socksErr string
	}{
		{"no auth", emptyUserPassword, nil, httpServer, ""},
		{"unneeded auth", emptyUserPassword, user, httpServer, ""},
		{"correct auth", userPassword, user, httpServer, ""},
		{"correct auth with HTTPS", userPassword, user, httpsServer, ""},
		{"missing auth", userPassword, nil, httpServer, "no acceptable authentication methods"},
		{"wrong auth", userPassword, wrongUser, httpServer, "username/password authentication failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxyAddr := StartTCPServerAndServe(t, func(ctx context.Context, conn net.Conn) error {
				// Don't check the error on the server side, because an error
				// is expected when auth fails in this test.
				_ = newServeFunc(tt.serverUserPassword)(ctx, conn)
				return nil
			})
			proxyURL := &url.URL{Scheme: proxyScheme, User: tt.clientUserInfo, Host: proxyAddr.ToHostStr()}
			resp, err := requestThroughProxy(proxyURL, tt.targetServer)
			if err == nil {
				_ = resp.Body.Close()
			}

			switch {
			case tt.socksErr == "":
				must.NoError(t, err)
				must.EqOp(t, http.StatusNoContent, resp.StatusCode)
			case proxyScheme == "http":
				must.NoError(t, err)
				must.EqOp(t, http.StatusProxyAuthRequired, resp.StatusCode)
				must.EqOp(t, "Basic", resp.Header.Get("Proxy-Authenticate"))
			default:
				must.ErrorContains(t, err, tt.socksErr)
			}
		})
	}
}
