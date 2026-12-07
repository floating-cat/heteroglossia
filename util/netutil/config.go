package netutil

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/quic-go/quic-go"
)

var (
	// Linux uses 7200 seconds for tcp_keepalive_time and 75 seconds for
	// tcp_keepalive_intvl. This app uses much shorter times, so that it finds
	// dead connections sooner.
	// https://github.com/golang/go/issues/62254
	// https://www.kernel.org/doc/Documentation/networking/ip-sysctl.txt

	keepAliveIdleTimeout = 120 * time.Second
	keepAliveInterval    = 30 * time.Second
	keepAliveConfig      = net.KeepAliveConfig{Enable: true, Idle: keepAliveIdleTimeout, Interval: keepAliveInterval}

	dialerTimeout              = 15 * time.Second
	dialerWithHandshakeTimeout = 30 * time.Second
	httpClientTimeout          = 5 * time.Minute

	httpReadHeaderTimeout         = 15 * time.Second
	httpClientTLSHandshakeTimeout = 15 * time.Second
	httpClientIdleConnTimeout     = 2 * time.Minute
	httpServerIdleTimeout         = 5 * time.Minute

	// connPreambleTimeout is the time limit for the preamble of a new
	// connection to a carrier server. The preamble is the first part of the
	// request. If the carrier uses TLS, the preamble also includes the TLS
	// handshake. The server reads the first part of the request to check the
	// authentication info or to find where to send the connection. Without this
	// limit, a client that sends nothing keeps the connection open forever.
	connPreambleTimeout = 30 * time.Second

	quicMaxIdleTimeout = 60 * time.Second

	// FirstWriteDelay is how long a carrier client waits for an initial
	// payload before it sends the auth info alone. In server-speaks-first
	// protocols such as MySQL and SMTP, clients read first and do not send data
	// immediately. Without this delay, the client would wait for the server,
	// and the carrier server would wait for the first request of the client.
	// Then both would wait forever.
	FirstWriteDelay = 100 * time.Millisecond
)

func NewHTTPClient(tr *http.Transport) *http.Client {
	return &http.Client{Transport: tr, Timeout: httpClientTimeout}
}

func NewHTTPServer(ctx context.Context, connContext func(ctx context.Context, c net.Conn) context.Context,
	handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		IdleTimeout:       httpServerIdleTimeout,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ConnContext:       connContext,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          200,
			MaxReceiveBufferPerConnection: 30 << 20, // 30 MB
			MaxReceiveBufferPerStream:     2 << 20,  // 2 MB
			SendPingTimeout:               keepAliveInterval,
		},
	}
}

func newUnencryptedHTTPServer(ctx context.Context, handler http.Handler) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		IdleTimeout:       httpServerIdleTimeout,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Protocols:         protocols,
	}
}

func NewHTTPTransport() *http.Transport {
	return &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          200,
		IdleConnTimeout:       httpClientIdleConnTimeout,
		TLSHandshakeTimeout:   httpClientTLSHandshakeTimeout,
		ResponseHeaderTimeout: httpReadHeaderTimeout,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: keepAliveInterval,
		},
	}
}

// Each caller must use a new config from newQUICConfig. Do not reuse a config.
func newQUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:           dialerTimeout,
		MaxIdleTimeout:                 quicMaxIdleTimeout,
		KeepAlivePeriod:                keepAliveInterval,
		MaxIncomingStreams:             200,
		InitialStreamReceiveWindow:     1 << 20,  // 1 MB
		MaxStreamReceiveWindow:         12 << 20, // 12 MB
		InitialConnectionReceiveWindow: 1 << 20,  // 1 MB
		MaxConnectionReceiveWindow:     30 << 20, // 30 MB
		Allow0RTT:                      true,
	}
}

// SetPreambleDeadline sets the read and write deadlines of conn to
// connPreambleTimeout from now. A server must call it before the first read
// from a new connection. Thus, if conn uses TLS, the limit also applies to the
// TLS handshake. After the server reads the preamble, it must call
// ClearDeadline.
func SetPreambleDeadline(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(connPreambleTimeout))
}

// ClearDeadline removes the read and write deadlines of conn.
func ClearDeadline(conn net.Conn) {
	_ = conn.SetDeadline(time.Time{})
}
