package netutil

import (
	"net"
	"regexp"

	"github.com/floating-cat/heteroglossia/util/strutil"
)

const (
	IPv4Localhost        = "127.0.0.1"
	IPv4LocalhostAnyPort = "127.0.0.1:0"
)

func JoinHostPort(host string, port uint16) string {
	return net.JoinHostPort(host, strutil.Uint16ToA(port))
}

// hostnameRFC1123Regex is a fork of the regex in this pull request:
// https://github.com/go-playground/validator/pull/1562
var hostnameRFC1123Regex = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)

func IsHostname(host string) bool {
	if net.ParseIP(host) != nil {
		return false
	}
	if isDottedDecimalIPv4(host) {
		return false
	}
	return hostnameRFC1123Regex.MatchString(host)
}

func IsIPOrHostname(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if isDottedDecimalIPv4(host) {
		return false
	}
	return hostnameRFC1123Regex.MatchString(host)
}

func isDottedDecimalIPv4(s string) bool {
	labels := 1
	labelLen := 0

	for _, c := range s {
		switch {
		case c == '.':
			if labelLen == 0 {
				return false
			}
			labels++
			labelLen = 0
		case c >= '0' && c <= '9':
			labelLen++
		default:
			return false
		}
	}

	return labels == 4 && labelLen > 0
}
