package ioutil

import (
	"crypto/tls"
	"net"
)

// bytesReadPreloadTLSConn is a bytesReadPreloadConn over a TLS connection. It
// also exposes the ConnectionState of the connection, so that net/http still
// serves HTTP/2 over it if ALPN negotiated "h2".
type bytesReadPreloadTLSConn struct {
	*bytesReadPreloadConn
	tlsConn *tls.Conn
}

func NewBytesReadPreloadTLSConn(preloadBs []byte, conn *tls.Conn) net.Conn {
	if len(preloadBs) > 0 {
		return &bytesReadPreloadTLSConn{&bytesReadPreloadConn{preloadBs, conn}, conn}
	}
	return conn
}

func (c *bytesReadPreloadTLSConn) ConnectionState() tls.ConnectionState {
	return c.tlsConn.ConnectionState()
}
