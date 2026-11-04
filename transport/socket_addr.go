package transport

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/ioutil"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/floating-cat/heteroglossia/util/strutil"
)

type SocketAddr struct {
	IP     *netip.Addr
	Domain string
	Port   uint16

	AddrType AddrType
}

type AddrType byte

const (
	IPv4   AddrType = 1
	IPv6   AddrType = 2
	Domain AddrType = 3
)

func NewSocketAddrByIP(ip *netip.Addr, port uint16) *SocketAddr {
	addr := new(SocketAddr)
	addr.IP = ip
	addr.Port = port

	if addr.IP.Is4() {
		addr.AddrType = IPv4
	} else {
		addr.AddrType = IPv6
	}
	return addr
}

func NewSocketAddrByDomain(domain string, port uint16) *SocketAddr {
	addr := new(SocketAddr)
	addr.Domain = domain
	addr.Port = port
	addr.AddrType = Domain
	return addr
}

// https://datatracker.ietf.org/doc/html/rfc1928#section-4
//  +------+----------+----------+
//  | ATYP | DST.ADDR | DST.PORT |
//  +------+----------+----------+
//  |  1   | Variable |    2     |
//  +------+----------+----------+

func ReadAddrWithType(r io.Reader, addressTypeBs [3]byte) (*SocketAddr, error) {
	addressType, err := ioutil.Read1(r)
	if err != nil {
		return nil, err
	}

	var ip *netip.Addr
	var domain string
	switch addressType {
	case addressTypeBs[0]:
		_, ipv4, err := ioutil.ReadN(r, 4)
		if err != nil {
			return nil, err
		}
		ip = new(netip.AddrFrom4([4]byte(ipv4)))
	case addressTypeBs[1]:
		_, ipv6, err := ioutil.ReadN(r, 16)
		if err != nil {
			return nil, err
		}
		ip = new(netip.AddrFrom16([16]byte(ipv6)))
	case addressTypeBs[2]:
		domain, err = ioutil.ReadStringByUint8(r)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.Newf("unknown address type %v", addressType)
	}
	_, portBs, err := ioutil.ReadN(r, 2)
	if err != nil {
		return nil, err
	}

	port := binary.BigEndian.Uint16(portBs)
	if ip != nil {
		return NewSocketAddrByIP(ip, port), nil
	}
	return NewSocketAddrByDomain(domain, port), nil
}

// Host examples:
//
// 127.0.0.1
// 127.0.0.1:80
// [::1]
// [::1]:80
// example.com
// example.com:80

func ParseSocketAddr(host string, requirePort bool, defaultPort uint16) (*SocketAddr, error) {
	if len(host) == 0 || strings.HasPrefix(host, ":") {
		return nil, errors.New("empty host")
	}

	if !requirePort && !hasPort(host) {
		host += ":" + strutil.Uint16ToA(defaultPort)
	}

	hostWithoutPort, portStr, err := net.SplitHostPort(host)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return newSocketAddrByHost(hostWithoutPort, uint16(port), host[0] == '[')
}

// Same as hasPort in net/http: an IPv6 host has a port only if a colon follows
// the closing bracket.
func hasPort(host string) bool {
	return strings.LastIndexByte(host, ':') > strings.LastIndexByte(host, ']')
}

func (addr *SocketAddr) ToHostStr() string {
	switch addr.AddrType {
	case IPv4, IPv6:
		return netutil.JoinHostPort(addr.IP.String(), addr.Port)
	default:
		return netutil.JoinHostPort(addr.Domain, addr.Port)
	}
}

func parseSocketAddrFromNetworkAddr(ctx context.Context, network, host string) (*SocketAddr, error) {
	host, portStr, err := net.SplitHostPort(host)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	port, err := net.DefaultResolver.LookupPort(ctx, network, portStr)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return newSocketAddrByHost(host, uint16(port), false)
}

func newSocketAddrByHost(host string, port uint16, ipv6Required bool) (*SocketAddr, error) {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		if ipv6Required {
			return nil, errors.Newf("require IPv6 address but found a domain: %v", host)
		}
		return NewSocketAddrByDomain(host, port), nil
	}

	if ipv6Required && !ip.Is6() {
		return nil, errors.Newf("require IPv6 address but found %v", host)
	}
	return NewSocketAddrByIP(&ip, port), nil
}
