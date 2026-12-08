package router

import (
	"context"
	"encoding/json/v2"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/direct"
	"github.com/floating-cat/heteroglossia/transport/reject"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/testutil/testconst"
	"github.com/shoenig/test/must"
)

// newTestRouter returns a router with rules for each policy type. The final
// policy is node2. The carrier client of each outbound is an outboundClient.
func newTestRouter(t *testing.T) *client {
	t.Helper()
	var rules conf.Rules
	err := json.Unmarshal([]byte(`[
		{"match": ["domain-full/localhost"], "policy": "direct"},
		{"match": ["domain-full/final.example"], "policy": "final"},
		{"match": ["domain-suffix/reject.example", "ip/192.0.2.1", "cidr/198.51.100.0/24"], "policy": "reject"},
		{"match": ["domain-full/node1.example", "ip-set-tag/private"], "policy": "node1"}
	]`), &rules)
	must.NoError(t, err)
	rules, err = rules.CopyWithNewRulesData(testconst.RuleSampleDBFile)
	must.NoError(t, err)

	carrierClients := map[string]transport.Client{
		"node1": outboundClient("node1"),
		"node2": outboundClient("node2"),
	}
	routing := &conf.Routing{Transport: conf.Transport{TCP: conf.NaiveProxyTransport}, Rules: rules, Final: "node2"}
	return newClient(routing, testconst.RuleSampleDBFile, carrierClients)
}

// outboundClient is a fake carrier client. Its value is the outbound name, so
// two fakes are equal only if they are for the same outbound.
type outboundClient string

func (c outboundClient) DialTCP(context.Context, *transport.SocketAddr) (net.Conn, error) {
	return nil, errors.Newf("fake carrier client for %v", string(c))
}

func TestRouterMatch(t *testing.T) {
	router := newTestRouter(t)
	tests := []struct {
		addr       *transport.SocketAddr
		nextClient transport.Client
		policy     string
	}{
		{domainAddr(t, "localhost"), direct.Client, conf.DirectPolicy},
		{domainAddr(t, "reject.example"), reject.Client, conf.RejectPolicy},
		{domainAddr(t, "www.reject.example"), reject.Client, conf.RejectPolicy},
		{ipAddr("192.0.2.1"), reject.Client, conf.RejectPolicy},
		{ipAddr("198.51.100.7"), reject.Client, conf.RejectPolicy},
		{domainAddr(t, "node1.example"), outboundClient("node1"), "node1"},
		{ipAddr("127.0.0.1"), outboundClient("node1"), "node1"},
		// The final rule and an address that no rule matches use the final
		// policy.
		{domainAddr(t, "final.example"), outboundClient("node2"), "node2"},
		{domainAddr(t, "other.example"), outboundClient("node2"), "node2"},
		{ipAddr("9.9.9.9"), outboundClient("node2"), "node2"},
	}
	for _, tt := range tests {
		nextClient, policy := router.route(tt.addr)
		must.EqOp(t, tt.nextClient, nextClient, must.Sprintf("addr: %v", tt.addr))
		// The policy of an outbound has a transport suffix, such as
		// "node1 (over NaiveProxy)". The space after the name makes sure that
		// "node1" does not match "node10".
		must.True(t, policy == tt.policy || strings.HasPrefix(policy, tt.policy+" "),
			must.Sprintf("addr: %v, policy: %v", tt.addr, policy))
	}
}

// TestRouterWithoutRouting checks that a router without routing config dials
// each address directly.
func TestRouterWithoutRouting(t *testing.T) {
	nextClient, policy := newClient(nil, testconst.RuleSampleDBFile, nil).route(domainAddr(t, "other.example"))
	must.EqOp(t, direct.Client, nextClient)
	must.EqOp(t, conf.DirectPolicy, policy)
}

func domainAddr(t *testing.T, domain string) *transport.SocketAddr {
	t.Helper()
	addr, err := transport.NewSocketAddrByDomain(domain, 80)
	must.NoError(t, err)
	return addr
}

func ipAddr(ip string) *transport.SocketAddr {
	return transport.NewSocketAddrByIP(netip.MustParseAddr(ip), 80)
}
