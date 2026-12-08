package sq_carrier

import (
	"testing"

	"github.com/floating-cat/heteroglossia/util/testutil"
	"github.com/quic-go/quic-go"
	"github.com/shoenig/test/must"
)

func TestGetQUICConnReusesLiveConn(t *testing.T) {
	c := newTestClient(t)
	conn, err := c.getQUICConn(t.Context())
	must.NoError(t, err)

	sameConn, err := c.getQUICConn(t.Context())
	must.NoError(t, err)
	must.EqOp(t, conn, sameConn)
}

func TestGetQUICConnRedialsClosedConn(t *testing.T) {
	c := newTestClient(t)
	conn, err := c.getQUICConn(t.Context())
	must.NoError(t, err)
	closeQUICConn(conn)

	newConn, err := c.getQUICConn(t.Context())
	must.NoError(t, err)
	must.NotEqOp(t, conn, newConn)
}

func newTestClient(t *testing.T) *client {
	t.Helper()
	hg := testutil.StartServer(t, newServer)
	c, err := NewClient(testutil.ToProxyNode(hg), false)
	must.NoError(t, err)
	t.Cleanup(func() {
		if c.(*client).quicConn != nil {
			closeQUICConn(c.(*client).quicConn)
		}
	})
	return c.(*client)
}

func closeQUICConn(conn *quic.Conn) {
	_ = conn.CloseWithError(connCloseErrCode, connCloseErrDesc)
}
