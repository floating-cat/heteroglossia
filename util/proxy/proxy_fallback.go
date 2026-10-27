//go:build !(darwin || linux)

package proxy

import (
	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/util/log"
)

func SetSystemProxy(string, uint16, *conf.HTTPSOCKSAuthInfo) (unsetProxy func()) {
	log.Warn("doesn't support the system proxy in this OS")
	return nil
}
