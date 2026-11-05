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

type NewClientFunc func(proxyNode *conf.ProxyNode) (transport.Client, error)
type NewServerFunc func(hg *conf.Hg, targetClient transport.Client, fallbackHTTPServer *fallback_http.Server) transport.Server

func TestClientServerConnection(t *testing.T, newClient NewClientFunc, newServer NewServerFunc) {
	t.Helper()
	hg := startTestServer(t, newServer)
	client, err := newClient(toProxyNode(hg))
	must.NoError(t, err)

	targetServer := startHTTPServer()
	defer targetServer.Close()
	httpClient := transport.NewRoutedHTTPClient(client)
	testRequestSuccess(t, httpClient, targetServer.URL)
}

// TestServerSpeaksFirst checks that the client can read data from the target
// before it sends data. Server-speaks-first protocols, such as MySQL and SMTP,
// need this.
func TestServerSpeaksFirst(t *testing.T, newClient NewClientFunc, newServer NewServerFunc) {
	t.Helper()
	hg := startTestServer(t, newServer)
	client, err := newClient(toProxyNode(hg))
	must.NoError(t, err)

	// Dial two times, because some clients make later connections in a
	// different way. For example, the np_carrier client uses "Fast Open" after
	// it knows that the server supports padding.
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

// TestClientWritesAfterFirstWriteDelay checks that data reaches the target
// intact if the client writes it after netutil.FirstWriteDelay. At that time,
// the client already sent the first request without a payload.
func TestClientWritesAfterFirstWriteDelay(t *testing.T, newClient NewClientFunc, newServer NewServerFunc) {
	t.Helper()
	hg := startTestServer(t, newServer)
	client, err := newClient(toProxyNode(hg))
	must.NoError(t, err)

	targetAddr := startTCPEchoServer(t)
	conn, err := client.DialTCP(t.Context(), targetAddr)
	must.NoError(t, err)
	defer func() {
		_ = conn.Close()
	}()
	time.Sleep(2 * netutil.FirstWriteDelay)

	// The payload is larger than a Shadowsocks chunk, so it spans several
	// chunks.
	payload := make([]byte, 200_000)
	randutil.Read(payload)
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

// TestServerServesFallbackWithWrongProtocol checks that the server serves the
// fallback site to a request with invalid protocols. This makes the server look
// like a normal HTTPS server.
func TestServerServesFallbackWithWrongProtocol(t *testing.T, newServer NewServerFunc) {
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

// TestServerRejectsPlainHTTP checks that a plain HTTP request to the TLS port
// receives the 400 response that the HTTPS server of net/http sends. This makes
// the server look like a normal HTTPS server.
func TestServerRejectsPlainHTTP(t *testing.T, newServer NewServerFunc) {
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

// TestHTTPSOCKSServer checks the proxy server that newServeFunc creates. This
// server uses the protocol of proxyScheme. The test checks that the server
// forwards a request only if the client sends the authentication info that the
// server requires.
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
		// socksErr is the error that a SOCKS5 client receives if the server
		// rejects it. It is empty if the server accepts the client. An HTTP
		// client receives a 407 response instead.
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
				// Do not check the error on the server side, because the server
				// returns an error if authentication fails in this test.
				_ = newServeFunc(tt.serverUserPassword)(ctx, conn)
				return nil
			})
			proxyURL := &url.URL{Scheme: proxyScheme, User: tt.clientUserInfo, Host: proxyAddr.String()}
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
