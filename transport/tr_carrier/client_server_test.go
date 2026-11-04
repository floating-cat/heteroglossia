package tr_carrier

import (
	"testing"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/fallback_http"
	"github.com/floating-cat/heteroglossia/util/testutil"
)

func TestTRClientServerConnection(t *testing.T) {
	testutil.TestClientServerConnection(t, newClient, newServer)
}

func TestTRServerSpeaksFirst(t *testing.T) {
	testutil.TestServerSpeaksFirst(t, newClient, newServer)
}

func TestTRClientWritesAfterFirstWriteDelay(t *testing.T) {
	testutil.TestClientWritesAfterFirstWriteDelay(t, newClient, newServer)
}

func TestTRServerServesFallbackWithWrongProtocol(t *testing.T) {
	testutil.TestServerServesFallbackWithWrongProtocol(t, newServer)
}

func TestTRServerRejectsPlainHTTP(t *testing.T) {
	testutil.TestServerRejectsPlainHTTP(t, newServer)
}

func newClient(proxyNode *conf.ProxyNode) (transport.Client, error) {
	return NewClient(proxyNode, false)
}

func newServer(hg *conf.Hg, targetClient transport.Client, fallbackHTTPServer *fallback_http.Server) transport.Server {
	return NewServer(hg, targetClient, fallbackHTTPServer)
}
