package socks

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"

	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/ioutil"
)

const (
	// https://www.rfc-editor.org/info/rfc1928/#section-4

	connectionAddressIPv4   byte = 0x01
	connectionAddressIPv6   byte = 0x04
	connectionAddressDomain byte = 0x03
)

/*
SOCKS5-like address
+------+----------+-----------------+
| ATYP | DST.ADDR |     DST.PORT    |
+------+----------+-----------------+
|  1B  | Variable | 2B (big-endian) |
+------+----------+-----------------+
*/

//goland:noinspection GoNameStartsWithPackageName
func SOCKSLikeAddrSizeInBytes(addr *transport.SocketAddr) int {
	// https://en.wikipedia.org/wiki/SOCKS#SOCKS5
	// Addr+Port(2)
	// the address data that follows. Depending on type:
	//   4 bytes for IPv4 address
	//   1 byte of name length followed by 1–255 bytes for the domain name
	//   16 bytes for IPv6 address
	switch addr.AddrType {
	case transport.IPv4:
		return 1 + 4 + 2
	case transport.IPv6:
		return 1 + 16 + 2
	default:
		return 1 + 1 + len(addr.Domain) + 2
	}
}

// invalidAddrError is the error ReadSOCKSLikeAddr returns for an address that
// it reads but can't use, unlike an error from reading. replyCode is the
// reply code that the SOCKS server sends back for it.
type invalidAddrError struct {
	err       error
	replyCode byte
}

func (e *invalidAddrError) Error() string {
	return e.err.Error()
}

func (e *invalidAddrError) Unwrap() error {
	return e.err
}

func ReadSOCKSLikeAddr(r io.Reader) (*transport.SocketAddr, error) {
	addressType, err := ioutil.Read1(r)
	if err != nil {
		return nil, err
	}

	var ip *netip.Addr
	var domain string
	switch addressType {
	case connectionAddressIPv4:
		_, ipv4, err := ioutil.ReadN(r, 4)
		if err != nil {
			return nil, err
		}
		ip = new(netip.AddrFrom4([4]byte(ipv4)))
	case connectionAddressIPv6:
		_, ipv6, err := ioutil.ReadN(r, 16)
		if err != nil {
			return nil, err
		}
		ip = new(netip.AddrFrom16([16]byte(ipv6)))
	case connectionAddressDomain:
		domain, err = ioutil.ReadStringByUint8(r)
		if err != nil {
			return nil, err
		}
	default:
		err = errors.Newf("unknown address type %v", addressType)
		return nil, &invalidAddrError{err, connectionAddrTypeNotSupported}
	}
	_, portBs, err := ioutil.ReadN(r, 2)
	if err != nil {
		return nil, err
	}

	port := binary.BigEndian.Uint16(portBs)
	if ip != nil {
		return transport.NewSocketAddrByIP(ip, port), nil
	}
	addr, err := transport.NewSocketAddrByDomain(domain, port)
	if err != nil {
		return nil, &invalidAddrError{err, connectionGeneralSOCKSServerFailure}
	}
	return addr, nil
}

func WriteSOCKSLikeAddr(buf *bytes.Buffer, addr *transport.SocketAddr) {
	writeAddrType(buf, addr)
	writeAddrAndPort(buf, addr)
}

func writeAddrType(buf *bytes.Buffer, addr *transport.SocketAddr) {
	switch addr.AddrType {
	case transport.IPv4:
		buf.WriteByte(connectionAddressIPv4)
	case transport.IPv6:
		buf.WriteByte(connectionAddressIPv6)
	default:
		buf.WriteByte(connectionAddressDomain)
	}
}

func writeAddrAndPort(buf *bytes.Buffer, addr *transport.SocketAddr) {
	switch addr.AddrType {
	case transport.IPv4, transport.IPv6:
		buf.Write(addr.IP.AsSlice())
	default:
		buf.WriteByte(byte(len(addr.Domain)))
		buf.Write([]byte(addr.Domain))
	}

	bs := make([]byte, 2)
	binary.BigEndian.PutUint16(bs, addr.Port)
	buf.Write(bs)
}
