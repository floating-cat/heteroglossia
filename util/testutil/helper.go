package testutil

import (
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
	"github.com/floating-cat/heteroglossia/transport/direct"
	"github.com/floating-cat/heteroglossia/transport/fallback_http"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/floating-cat/heteroglossia/util/testutil/testconst"
	"github.com/shoenig/test/must"
)

const serverStartupDelay = 10 * time.Millisecond

// StartServer starts the server that newServer creates, with the example
// server config and free ports. It returns the config of the server. The
// server sends the proxy requests to their targets directly.
func StartServer(t *testing.T, newServer NewServerFunc) *conf.Hg {
	t.Helper()
	hg := newServerExampleHg(t)
	useFreePorts(t, hg)

	ctx, cancel := context.WithCancel(t.Context())
	fallbackHTTPServer := fallback_http.NewServer(ctx, hg)
	// Call newServer in the test goroutine, not in the server goroutine. A
	// newServer can keep the server that it creates for the test. Thus, the
	// test can read that server after StartServer returns, without a data
	// race.
	server := newServer(hg, direct.Client, fallbackHTTPServer)
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- server.ListenAndServe(ctx)
	}()
	time.Sleep(serverStartupDelay)

	// Wait for the server and its fallback site to stop, so that they do not
	// outlive the test, and the test still checks their errors.
	t.Cleanup(func() {
		cancel()
		must.NoError(t, <-serverErr)
		must.NoError(t, fallbackHTTPServer.Wait())
	})
	return hg
}

// newServerExampleHg parses the example server config and returns its hg
// inbound. Each call returns a new hg, so a test can change it. The ports are
// the fixed ports of the example config.
func newServerExampleHg(t *testing.T) *conf.Hg {
	t.Helper()
	serverConf, err := conf.Parse(testconst.ServerExampleConfFile, testconst.RuleSampleDBFile)
	must.NoError(t, err)
	hg := serverConf.Inbounds.Hg
	must.NotNil(t, hg)
	return hg
}

func startTCPStringServer(t *testing.T, s string) *transport.SocketAddr {
	return StartTCPServerAndServe(t, func(ctx context.Context, conn net.Conn) error {
		_, err := io.WriteString(conn, s)
		return err
	})
}

// startTCPEchoServer starts a TCP server that echoes the data that it receives,
// until the client closes its write side.
func startTCPEchoServer(t *testing.T) *transport.SocketAddr {
	return StartTCPServerAndServe(t, func(ctx context.Context, conn net.Conn) error {
		_, err := io.Copy(conn, conn)
		return err
	})
}

// StartTCPServerAndServe starts a TCP server that serves a single connection
// with serve, and returns its address. The test fails if serve returns an
// error.
func StartTCPServerAndServe(t *testing.T, serve ServeFunc) *transport.SocketAddr {
	t.Helper()
	ln, err := net.Listen("tcp", netutil.IPv4LocalhostAnyPort)
	must.NoError(t, err)

	serveErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		_ = ln.Close()
		if err != nil {
			// The cleanup closes the listener if no connection arrives.
			if errors.Is(err, net.ErrClosed) {
				err = nil
			}
			serveErr <- err
			return
		}
		err = serve(t.Context(), conn)
		_ = conn.Close()
		serveErr <- err
	}()
	// Wait for the server to finish, so that it does not outlive the test, and
	// the test goroutine checks its error.
	t.Cleanup(func() {
		_ = ln.Close()
		must.NoError(t, receiveWithTimeout(t, serveErr))
	})

	socketAddr, err := transport.ParseSocketAddr(ln.Addr().String(), true, 0)
	must.NoError(t, err)
	return socketAddr
}

var noContentHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
})

func startHTTPServer() *httptest.Server {
	return httptest.NewServer(noContentHandler)
}

func startHTTPSServer() *httptest.Server {
	return httptest.NewTLSServer(noContentHandler)
}

func requestThroughProxy(proxyURL *url.URL, httpServer *httptest.Server) (*http.Response, error) {
	tr := netutil.NewHTTPTransport()
	tr.Proxy = http.ProxyURL(proxyURL)
	// Trust the certificate of the HTTPS server.
	tr.TLSClientConfig = httpServer.Client().Transport.(*http.Transport).TLSClientConfig
	// Close the connection after the request, so that the handler of the proxy
	// server returns and does not wait for the next request.
	tr.DisableKeepAlives = true
	return netutil.NewHTTPClient(tr).Get(httpServer.URL)
}

func testRequest(t *testing.T, client *http.Client, addr string) *http.Response {
	t.Helper()
	resp, err := client.Get(addr)
	must.NoError(t, err)
	return resp
}

func testRequestSuccess(t *testing.T, client *http.Client, addr string) {
	t.Helper()
	resp := testRequest(t, client, addr)
	_ = resp.Body.Close()
	must.Between(t, 200, resp.StatusCode, 299)
}

// useFreePorts replaces the fixed ports from the example config with free
// ports. This prevents port conflicts between test packages that go test runs
// in parallel.
func useFreePorts(t *testing.T, hg *conf.Hg) {
	t.Helper()
	tcpPorts := freeTCPPorts(t, 2)
	hg.TCPPort = &tcpPorts[0]
	hg.TLSPort = tcpPorts[1]
	hg.QUICPort = freeUDPPort(t)
}

func freeTCPPorts(t *testing.T, n int) []uint16 {
	t.Helper()
	ports := make([]uint16, n)
	for i := range ports {
		ln, err := net.Listen("tcp", ":0")
		must.NoError(t, err)
		// Close the listeners only after the loop selects all the ports, so
		// that the OS is unlikely to assign the same port twice.
		//goland:noinspection GoDeferInLoop
		defer func(ln net.Listener) {
			_ = ln.Close()
		}(ln)
		ports[i] = uint16(ln.Addr().(*net.TCPAddr).Port)
	}
	return ports
}

func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	conn, err := net.ListenPacket("udp", ":0")
	must.NoError(t, err)
	defer func() {
		_ = conn.Close()
	}()
	return uint16(conn.LocalAddr().(*net.UDPAddr).Port)
}

// ToProxyNode returns the outbound config that a client uses to connect to the
// server of hg.
func ToProxyNode(hg *conf.Hg) *conf.ProxyNode {
	return &conf.ProxyNode{
		Host:              hg.Host,
		Password:          hg.Password,
		TCPPort:           hg.TCPPort,
		TLSPort:           hg.TLSPort,
		TLSCustomCertFile: hg.TLSCertKeyPair.CertFile,
		QUICPort:          hg.QUICPort,
	}
}

// CallWithTimeout calls f in a new goroutine and returns its results. It fails
// the test if f takes longer than testconst.OperationTimeout.
func CallWithTimeout[V any](t *testing.T, f func() (V, error)) (V, error) {
	t.Helper()
	type result struct {
		v   V
		err error
	}
	results := make(chan result, 1)
	go func() {
		v, err := f()
		results <- result{v, err}
	}()
	r := receiveWithTimeout(t, results)
	return r.v, r.err
}

// readAllWithTimeout reads conn until EOF, and fails the test if that takes
// longer than testconst.OperationTimeout or if the read fails.
func readAllWithTimeout(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	bs, err := CallWithTimeout(t, func() ([]byte, error) {
		return io.ReadAll(conn)
	})
	must.NoError(t, err)
	return bs
}

// receiveWithTimeout returns the value from ch. It fails the test if no value
// arrives within testconst.OperationTimeout.
func receiveWithTimeout[V any](t *testing.T, ch <-chan V) V {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(testconst.OperationTimeout):
		t.Fatalf("timed out after %v waiting for a value", testconst.OperationTimeout)
		var zero V
		return zero
	}
}
