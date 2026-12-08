package netutil

import (
	"strings"
	"testing"

	"github.com/shoenig/test/must"
)

func TestJoinHostPort(t *testing.T) {
	must.EqOp(t, "example.com:443", JoinHostPort("example.com", 443))
	must.EqOp(t, "127.0.0.1:80", JoinHostPort("127.0.0.1", 80))
	must.EqOp(t, "[::1]:80", JoinHostPort("::1", 80))
}

func TestIsHostnameAndIsIPOrHostname(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	tests := []struct {
		host           string
		isHostname     bool
		isIPOrHostname bool
	}{
		{"localhost", true, true},
		{"example.com", true, true},
		{"a-b.example.com", true, true},
		{label63 + ".com", true, true},
		{label63 + "a.com", false, false},
		{"-a.com", false, false},
		{"a-.com", false, false},
		{"a..b", false, false},
		{"a_b.com", false, false},
		{"", false, false},
		{"127.0.0.1", false, true},
		{"::1", false, true},
		{"2001:db8::1", false, true},
		// A dotted decimal string that is not a valid IPv4 address is not a
		// hostname.
		{"256.1.1.1", false, false},
		{"01.2.3.4", false, false},
		// A string with fewer than four numbers is a valid hostname.
		{"1.2.3", true, true},
	}
	for _, tt := range tests {
		must.EqOp(t, tt.isHostname, IsHostname(tt.host), must.Sprintf("IsHostname(%q)", tt.host))
		must.EqOp(t, tt.isIPOrHostname, IsIPOrHostname(tt.host), must.Sprintf("IsIPOrHostname(%q)", tt.host))
	}
}
