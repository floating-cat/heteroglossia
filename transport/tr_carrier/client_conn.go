package tr_carrier

import (
	"bytes"
	"net"
	"sync"
	"time"

	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/socks"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/ioutil"
	"github.com/floating-cat/heteroglossia/util/netutil"
	pool "github.com/libp2p/go-buffer-pool"
)

type clientConn struct {
	net.Conn
	accessAddr   *transport.SocketAddress
	passwordHash [56]byte

	writeOnce sync.Once
	// firstWriteErr is the error from writing the first request, kept so later
	// writes still report it when firstWriteTimer's write fails.
	firstWriteErr error
	// write the first request after firstWriteTimer expires because clients in
	// some server-speaks-first protocols read first and send nothing right
	// away.
	firstWriteTimer *time.Timer
}

var _ net.Conn = (*clientConn)(nil)
var _ ioutil.CloseWriter = (*clientConn)(nil)

func newClientConn(conn net.Conn, accessAddr *transport.SocketAddress, passwordHash [56]byte) *clientConn {
	c := &clientConn{Conn: conn, accessAddr: accessAddr, passwordHash: passwordHash}
	c.firstWriteTimer = time.AfterFunc(netutil.FirstWriteDelay, func() {
		_, written, err := c.writeOptionalPayloadOnce(nil)
		if written && err != nil {
			_ = c.Conn.Close()
		}
	})
	return c
}

func (c *clientConn) Write(p []byte) (n int, err error) {
	n, written, err := c.writeOptionalPayloadOnce(p)
	if written || err != nil {
		return n, err
	}
	return c.Conn.Write(p)
}

func (c *clientConn) writeOptionalPayloadOnce(payload []byte) (n int, written bool, err error) {
	c.writeOnce.Do(func() {
		written = true
		n, c.firstWriteErr = c.writeClientFirstPayload(payload)
	})
	return n, written, c.firstWriteErr
}

/*
https://trojan-gfw.github.io/trojan/protocol
+-----------------------+---------+----------------+---------+----------+
| hex(SHA224(password)) |  CRLF   | Trojan Request |  CRLF   | Payload  |
+-----------------------+---------+----------------+---------+----------+
|          56           | X'0D0A' |    Variable    | X'0D0A' | Variable |
+-----------------------+---------+----------------+---------+----------+
*/

func (c *clientConn) writeClientFirstPayload(payload []byte) (int, error) {
	headerSize := 56 + 2 + socksLikeRequestSizeInBytes(c.accessAddr) + 2
	firstPayloadBs := pool.Get(headerSize + len(payload))
	defer pool.Put(firstPayloadBs)

	buf := bytes.NewBuffer(firstPayloadBs[:0])
	buf.Write(c.passwordHash[:])
	buf.Write(crlf)
	writeSOCKSLikeConnectionCommandRequest(buf, c.accessAddr)
	buf.Write(crlf)
	buf.Write(payload)

	count, err := buf.WriteTo(c.Conn)
	n := int(max(count-int64(headerSize), 0))
	return n, errors.WithStack(err)
}

func (c *clientConn) CloseWrite() error {
	// The server needs the write once even when there's no payload at all.
	_, _, err := c.writeOptionalPayloadOnce(nil)
	if err != nil {
		return err
	}
	return ioutil.CloseWrite(c.Conn)
}

func (c *clientConn) Close() error {
	c.firstWriteTimer.Stop()
	return c.Conn.Close()
}

/*
SOCKS5-like request
+-----+------+----------+----------+
| CMD | ATYP | DST.ADDR | DST.PORT |
+-----+------+----------+----------+
|  1  |  1   | Variable |    2     |
+-----+------+----------+----------+
*/

func socksLikeRequestSizeInBytes(addr *transport.SocketAddress) int {
	return 1 + socks.SOCKSLikeAddrSizeInBytes(addr)
}

func writeSOCKSLikeConnectionCommandRequest(buf *bytes.Buffer, addr *transport.SocketAddress) {
	buf.WriteByte(socks.ConnectionCommandConnect)
	socks.WriteSOCKSLikeAddr(buf, addr)
}
