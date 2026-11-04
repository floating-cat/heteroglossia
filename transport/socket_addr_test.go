package transport

import (
	"strings"
	"testing"

	"github.com/shoenig/test/must"
)

func TestNewSocketAddrByDomainRejectsEmptyDomain(t *testing.T) {
	_, err := NewSocketAddrByDomain("", 80)
	must.Error(t, err)
}

func TestParseSocketAddrRejectsEmptyHost(t *testing.T) {
	_, err := ParseSocketAddr(":80", false, 0)
	must.Error(t, err)
}

func TestParseSocketAddrChecksDomainLength(t *testing.T) {
	longestDomain := strings.Repeat("a", maxDomainLen)
	addr, err := ParseSocketAddr(longestDomain+":80", true, 0)
	must.NoError(t, err)
	must.EqOp(t, longestDomain, addr.Domain)

	_, err = ParseSocketAddr(longestDomain+"a:80", true, 0)
	must.Error(t, err)
}
