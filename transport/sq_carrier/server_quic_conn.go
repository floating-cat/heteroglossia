package sq_carrier

import (
	"context"
	"crypto/subtle"
	"sync"
	"time"

	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/socks"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/ioutil"
	"github.com/floating-cat/heteroglossia/util/log"
	pool "github.com/libp2p/go-buffer-pool"
	"github.com/quic-go/quic-go"
)

type serverQUICConn struct {
	*server
	quicConn *quic.Conn

	ctx      context.Context
	cancel   context.CancelFunc
	authOnce sync.Once
	authDone chan struct{}
}

func newServerQUICConn(ctx context.Context, server *server, quicConn *quic.Conn) *serverQUICConn {
	ctx, cancel := context.WithCancel(ctx)
	return &serverQUICConn{server: server, quicConn: quicConn, ctx: ctx, cancel: cancel, authDone: make(chan struct{})}
}

func (c *serverQUICConn) handleAuthTimeout() {
	select {
	case <-c.ctx.Done():
		_ = c.close()
	case <-c.authDone:
	case <-time.After(authTimeout):
		_ = c.close()
	}
}

func (c *serverQUICConn) handleStreams() {
	for {
		stream, err := c.quicConn.AcceptStream(c.ctx)
		if err != nil {
			if !errors.IsClosedOrCanceled(err) {
				log.InfoWithError("fail to accept a QUIC stream", errors.WithStack(err))
			}
			return
		}
		go func() {
			err := c.handleStream(stream)
			stream.CancelRead(streamConnCloseErrCode)
			_ = stream.Close()
			if err != nil {
				log.InfoWithError("fail to handle a QUIC stream", err)
			}
		}()
	}
}

func (c *serverQUICConn) handleStream(stream *quic.Stream) error {
	command, err := ioutil.Read1(stream)
	if err != nil {
		return err
	}

	switch command {
	case authCommand:
		err := c.handleAuthCommand(stream)
		if err != nil {
			_ = c.close()
		}
		return err
	case tcpConnectCommand:
		err := c.waitForAuthAndHandshake()
		if err != nil {
			return err
		}
		return c.handleTCPConnectCommand(stream)
	default:
		return errors.Newf("unsupported command type %v", command)
	}
}

func (c *serverQUICConn) handleAuthCommand(stream *quic.Stream) error {
	authHashBs := pool.Get(len(c.authHash))
	defer pool.Put(authHashBs)
	err := ioutil.ReadFull(stream, authHashBs)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(authHashBs, c.authHash[:]) != 1 {
		return errors.New("incorrect auth hash")
	}
	c.authOnce.Do(func() {
		close(c.authDone)
	})
	return nil
}

// waitForAuthAndHandshake blocks until the connection is authenticated and the
// handshake is complete. It waits for the handshake because commands may arrive
// as 0-RTT data.
func (c *serverQUICConn) waitForAuthAndHandshake() error {
	select {
	case <-c.ctx.Done():
		return errors.WithStack(c.ctx.Err())
	case <-c.authDone:
	}
	select {
	case <-c.quicConn.Context().Done():
		// The connection closed before the handshake completed, for example
		// because the handshake failed.
		return errors.WithStack(context.Cause(c.quicConn.Context()))
	case <-c.quicConn.HandshakeComplete():
		return nil
	}
}

func (c *serverQUICConn) handleTCPConnectCommand(stream *quic.Stream) error {
	accessAddr, err := socks.ReadSOCKSLikeAddr(stream)
	if err != nil {
		return err
	}
	return transport.ForwardTCP(c.ctx, accessAddr, newStreamConn(stream, c.quicConn), c.targetClient)
}

func (c *serverQUICConn) close() error {
	c.cancel()
	return c.quicConn.CloseWithError(connCloseErrCode, connCloseErrDesc)
}
