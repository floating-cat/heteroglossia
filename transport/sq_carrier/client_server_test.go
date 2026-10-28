package sq_carrier

import (
	"testing"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/fallback_http"
	"github.com/floating-cat/heteroglossia/util/testutil"
)

func TestSQClientServerConnection(t *testing.T) {
	testutil.TestClientServerConnection(t, newClient, newServer)
}

func TestSQServerSpeaksFirst(t *testing.T) {
	testutil.TestServerSpeaksFirst(t, newClient, newServer)
}

func TestSQClientWritesAfterFirstWriteDelay(t *testing.T) {
	testutil.TestClientWritesAfterFirstWriteDelay(t, newClient, newServer)
}

func newClient(proxyNode *conf.ProxyNode) (transport.Client, error) {
	return NewClient(proxyNode, false)
}

func newServer(hg *conf.Hg, targetClient transport.Client, _ *fallback_http.Server) transport.Server {
	return NewServer(hg, targetClient)
}
