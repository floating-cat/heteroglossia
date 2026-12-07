package proxy

import (
	"runtime"

	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/util/log"
)

func SetSystemProxy(host string, port uint16, userPassword *transport.UserPassword) (unsetProxy func()) {
	switch runtime.GOOS {
	case "linux":
		return setLinuxSystemProxy(host, port, userPassword)
	case "darwin":
		return setMacOSSystemProxy(host, port, userPassword)
	default:
		log.Warn("doesn't support the system proxy in this OS")
		return nil
	}
}
