//go:build !(darwin || linux)

package proxy

import (
	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/util/log"
)

func SetSystemProxy(string, uint16, *transport.UserPassword) (unsetProxy func()) {
	log.Warn("doesn't support the system proxy in this OS")
	return nil
}
