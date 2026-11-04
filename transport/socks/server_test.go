package socks

import (
	"testing"

	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/direct"
	"github.com/floating-cat/heteroglossia/util/testutil"
)

func TestSOCKSServer(t *testing.T) {
	testutil.TestHTTPSOCKSServer(t, "socks5", newServeFunc)
}

func newServeFunc(userPassword *transport.UserPassword) testutil.ServeFunc {
	return NewServer(userPassword, direct.Client).Serve
}
