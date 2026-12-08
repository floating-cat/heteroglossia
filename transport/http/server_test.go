package http

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/direct"
	"github.com/floating-cat/heteroglossia/transport/reject"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/floating-cat/heteroglossia/util/testutil"
	"github.com/floating-cat/heteroglossia/util/testutil/testconst"
	"github.com/shoenig/test/must"
)

func TestHTTPServer(t *testing.T) {
	testutil.TestHTTPSOCKSServer(t, "http", newServeFunc)
}

// TestHTTPServerSendsEachRequestToItsHost checks that requests for different
// hosts on one connection each go to their own host.
func TestHTTPServerSendsEachRequestToItsHost(t *testing.T) {
	servers := map[string]*httptest.Server{}
	for _, name := range []string{"A", "B"} {
		servers[name] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, name)
		}))
		defer servers[name].Close()
	}

	serverAddr := testutil.StartTCPServerAndServe(t, newServeFunc(&transport.UserPassword{}))
	conn, err := net.Dial("tcp", serverAddr.String())
	must.NoError(t, err)
	defer func() {
		_ = conn.Close()
	}()
	must.NoError(t, conn.SetDeadline(time.Now().Add(testconst.OperationTimeout)))

	connReader := bufio.NewReader(conn)
	for _, name := range []string{"A", "B", "A"} {
		req, err := http.NewRequest(http.MethodGet, servers[name].URL, nil)
		must.NoError(t, err)
		must.NoError(t, req.WriteProxy(conn))
		resp, err := http.ReadResponse(connReader, req)
		must.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		must.NoError(t, err)
		must.EqOp(t, name, string(body))
	}
}

// TestHTTPServerRelaysPipelinedRequests checks that a client receives all
// responses when it sends its requests before the earlier responses arrive.
func TestHTTPServerRelaysPipelinedRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.Path)
	}))
	defer server.Close()

	serverAddr := testutil.StartTCPServerAndServe(t, newServeFunc(&transport.UserPassword{}))
	conn, err := net.Dial("tcp", serverAddr.String())
	must.NoError(t, err)
	defer func() {
		_ = conn.Close()
	}()
	must.NoError(t, conn.SetDeadline(time.Now().Add(testconst.OperationTimeout)))

	paths := []string{"/a", "/b", "/c"}
	for _, path := range paths {
		req, err := http.NewRequest(http.MethodGet, server.URL+path, nil)
		must.NoError(t, err)
		must.NoError(t, req.WriteProxy(conn))
	}
	connReader := bufio.NewReader(conn)
	for _, path := range paths {
		resp, err := http.ReadResponse(connReader, nil)
		must.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		must.NoError(t, err)
		must.EqOp(t, path, string(body))
	}
}

// TestHTTPServerRepliesForbiddenWhenRejected checks that a client receives a
// Forbidden response if the outbound rejects the target.
func TestHTTPServerRepliesForbiddenWhenRejected(t *testing.T) {
	serverAddr := testutil.StartTCPServerAndServe(t, func(ctx context.Context, conn net.Conn) error {
		// Do not check the error on the server side, because Serve returns an
		// error if the outbound rejects the connection.
		_ = NewServer(&transport.UserPassword{}, reject.Client).Serve(ctx, conn)
		return nil
	})
	resp, err := newProxyClient(serverAddr.String()).Get("http://example.com/")
	must.NoError(t, err)
	_ = resp.Body.Close()
	must.EqOp(t, http.StatusForbidden, resp.StatusCode)
}

// TestHTTPServerRelaysResponseEndedByClose checks that a client receives the
// end of a response. The length of this response is known only when the target
// closes the connection.
func TestHTTPServerRelaysResponseEndedByClose(t *testing.T) {
	ln, err := net.Listen("tcp", netutil.IPv4LocalhostAnyPort)
	must.NoError(t, err)
	defer func() {
		_ = ln.Close()
	}()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() {
			_ = conn.Close()
		}()
		_, err = http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello")
	}()

	serverAddr := testutil.StartTCPServerAndServe(t, newServeFunc(&transport.UserPassword{}))
	resp, err := newProxyClient(serverAddr.String()).Get("http://" + ln.Addr().String())
	must.NoError(t, err)
	defer func() {
		_ = resp.Body.Close()
	}()
	body, err := io.ReadAll(resp.Body)
	must.NoError(t, err)
	must.EqOp(t, "hello", string(body))
}

func newProxyClient(proxyAddr string) *http.Client {
	proxyURL := &url.URL{Scheme: "http", Host: proxyAddr}
	return &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   testconst.OperationTimeout,
	}
}

func newServeFunc(userPassword *transport.UserPassword) testutil.ServeFunc {
	return NewServer(userPassword, direct.Client).Serve
}
