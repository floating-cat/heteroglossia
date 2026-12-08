package np_carrier

import (
	"testing"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/util/testutil"
	"github.com/floating-cat/heteroglossia/util/testutil/testconst"
	"github.com/shoenig/test/must"
)

// TestReserveOrDialReservesSlot checks that reserveOrDial reserves a slot on a
// cached connection that accepts requests. Then it does not dial.
func TestReserveOrDialReservesSlot(t *testing.T) {
	hg := testutil.StartServer(t, newServer)
	c := newTestClient(t, hg.TLSPort)
	conn, err := c.newClientConn(t.Context())
	must.NoError(t, err)
	t.Cleanup(func() {
		_ = conn.clientConn.Close()
	})
	c.clientConn = conn

	reservedConn, pendingDial, err := c.reserveOrDial(t.Context(), conn)
	must.NoError(t, err)
	must.Nil(t, pendingDial)
	must.EqOp(t, conn, reservedConn)
	must.True(t, conn.used)
	must.EqOp(t, 1, conn.clientConn.InFlight())
}

func newTestClient(t *testing.T, port uint16) *client {
	t.Helper()
	proxyNode := &conf.ProxyNode{Host: "localhost", Password: &conf.Password{},
		TLSPort: port, TLSCustomCertFile: testconst.TLSTestCertFile}
	c, err := NewClient(proxyNode, false)
	must.NoError(t, err)
	return c.(*client)
}
