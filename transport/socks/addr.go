package socks

import (
	"io"

	"github.com/floating-cat/heteroglossia/transport"
)

const (
	// https://datatracker.ietf.org/doc/html/rfc1928#section-4
	connectionAddressIPv4   byte = 0x01
	connectionAddressIPv6   byte = 0x04
	connectionAddressDomain byte = 0x03
)

var socksAddressType = [3]byte{connectionAddressIPv4, connectionAddressIPv6, connectionAddressDomain}

func ReadSOCKSLikeAddr(r io.Reader) (dest *transport.SocketAddr, err error) {
	return transport.ReadAddrWithType(r, socksAddressType)
}
