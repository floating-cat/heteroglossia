package reject

import (
	"testing"

	"github.com/floating-cat/heteroglossia/transport"
	"github.com/shoenig/test/must"
)

func TestRejectDialTCP(t *testing.T) {
	addr, err := transport.NewSocketAddrByDomain("example.com", 80)
	must.NoError(t, err)

	conn, err := Client.DialTCP(t.Context(), addr)
	must.Error(t, err)
	must.Nil(t, conn)
}
