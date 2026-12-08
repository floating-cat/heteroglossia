package router

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/direct"
	"github.com/floating-cat/heteroglossia/transport/np_carrier"
	"github.com/floating-cat/heteroglossia/transport/reject"
	"github.com/floating-cat/heteroglossia/transport/sq_carrier"
	"github.com/floating-cat/heteroglossia/transport/ss_carrier"
	"github.com/floating-cat/heteroglossia/transport/tr_carrier"
	"github.com/floating-cat/heteroglossia/util/contextutil"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/log"
	"github.com/floating-cat/heteroglossia/util/updater"
)

type client struct {
	protocol string
	// The updater replaces rules while DialTCP reads them.
	rules          atomic.Pointer[conf.Rules]
	final          string
	ruleDBFilePath string

	carrierClients map[string]transport.Client
	httpClient     *http.Client
}

var _ transport.Client = (*client)(nil)

// NewClient builds one carrier client for each outbound before the first dial.
// Thus, a stateful carrier such as SunnyQUIC shares its connection across
// dials, and a bad outbound config stops this app at startup.
func NewClient(routing *conf.Routing, outbounds map[string]*conf.ProxyNode,
	ruleDBFilePath string, autoUpdateRuleFiles bool, tlsKeyLog bool) (transport.Client, error) {
	carrierClients := make(map[string]transport.Client, len(outbounds))
	if routing != nil {
		for name, proxyNode := range outbounds {
			carrierClient, err := newCarrierClient(routing.Transport.TCP, proxyNode, tlsKeyLog)
			if err != nil {
				return nil, errors.Newf("fail to create the client for 'outbounds.%v': %w", name, err)
			}
			carrierClients[name] = carrierClient
		}
	}
	router := newClient(routing, ruleDBFilePath, carrierClients)
	if autoUpdateRuleFiles {
		go updater.StartUpdateCron(router.updateRouting)
	}
	return router, nil
}

// newClient lets tests give fake carrier clients. A nil routing sends each
// dial directly.
func newClient(routing *conf.Routing, ruleDBFilePath string, carrierClients map[string]transport.Client) *client {
	c := &client{
		final:          conf.DirectPolicy,
		ruleDBFilePath: ruleDBFilePath,
		carrierClients: carrierClients,
	}
	rules := conf.Rules{}
	if routing != nil {
		c.protocol = routing.Transport.Protocol()
		rules = routing.Rules
		c.final = routing.Final
	}
	c.rules.Store(&rules)
	c.httpClient = transport.NewRoutedHTTPClient(c)
	return c
}

func newCarrierClient(transport conf.TCPTransport, proxyNode *conf.ProxyNode, tlsKeyLog bool) (transport.Client, error) {
	switch transport {
	case conf.ShadowsocksTransport, conf.ShadowsocksTransportAlias:
		return ss_carrier.NewClient(proxyNode), nil
	case conf.TrojanTransport, conf.TrojanTransportAlias:
		return tr_carrier.NewClient(proxyNode, tlsKeyLog)
	case conf.NaiveProxyTransport, conf.NaiveProxyTransportAlias:
		return np_carrier.NewClient(proxyNode, tlsKeyLog)
	case conf.SunnyQUICTransport, conf.SunnyQUICTransportAlias:
		return sq_carrier.NewClient(proxyNode, tlsKeyLog)
	default:
		return nil, errors.Newf("unsupported transport type: %v", transport)
	}
}

func (c *client) DialTCP(ctx context.Context, addr *transport.SocketAddr) (net.Conn, error) {
	nextClient, policy := c.route(addr)
	log.Info("routing",
		contextutil.SourceTag, ctx.Value(contextutil.SourceTag),
		contextutil.InboundTag, ctx.Value(contextutil.InboundTag),
		contextutil.AccessTag, addr.String(),
		contextutil.PolicyTag, cmp.Or[any](ctx.Value(contextutil.PolicyTag), policy))
	return nextClient.DialTCP(ctx, addr)
}

// route returns the client that dials addr, and the policy name for the log.
func (c *client) route(addr *transport.SocketAddr) (transport.Client, string) {
	policy := c.match(addr)
	if policy == conf.FinalPolicy || policy == "" {
		policy = c.final
	}
	switch policy {
	case conf.DirectPolicy:
		return direct.Client, policy
	case conf.RejectPolicy:
		return reject.Client, policy
	default:
		// The config validation makes sure that each policy names an outbound.
		return c.carrierClients[policy], fmt.Sprintf("%v (over %v)", policy, c.protocol)
	}
}

// match returns the policy of the first rule that matches addr, or "" if no
// rule matches.
func (c *client) match(addr *transport.SocketAddr) string {
	isIP := addr.AddrType == transport.IPv4 || addr.AddrType == transport.IPv6
	for _, rule := range *c.rules.Load() {
		if isIP && rule.Matcher.MatchIP(addr.IP) || !isIP && rule.Matcher.MatchDomain(addr.Domain) {
			return rule.Policy
		}
	}
	return ""
}

func (c *client) updateRouting() {
	success, err := updater.UpdateRuleDBFile(c.ruleDBFilePath, c.httpClient)
	if err != nil {
		log.WarnWithError("fail to update rules database file", err)
		return
	}
	if !success {
		return
	}

	rules := *c.rules.Load()
	// Without rules, nothing reads the rules data. Thus, there is nothing to
	// reload and no update to log.
	if len(rules) == 0 {
		return
	}
	newRules, err := rules.CopyWithNewRulesData(c.ruleDBFilePath)
	if err != nil {
		log.WarnWithError("fail to update rules' 'matcher'", err)
		return
	}
	c.rules.Store(&newRules)
	log.Info("update rules database file successfully")
}
