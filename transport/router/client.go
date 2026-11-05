package router

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/http"
	"sync"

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
	routing        *conf.Routing
	routingRWMutex sync.RWMutex
	outbounds      map[string]*conf.ProxyNode
	ruleDBFilePath string
	tlsKeyLog      bool

	// carrierClients caches one carrier client for each outbound, so that the
	// router builds a stateful transport only once, not on each DialTCP call.
	// For example, SunnyQUIC is stateful: it multiplexes each request over one
	// shared QUIC connection.
	carrierClients      map[string]transport.Client
	carrierClientsMutex sync.Mutex

	httpClient *http.Client
}

var _ transport.Client = (*client)(nil)

func NewClient(routing *conf.Routing, outbounds map[string]*conf.ProxyNode,
	ruleDBFilePath string, autoUpdateRuleFiles bool, tlsKeyLog bool) transport.Client {
	router := &client{
		routing:        routing,
		outbounds:      outbounds,
		ruleDBFilePath: ruleDBFilePath,
		tlsKeyLog:      tlsKeyLog,
		carrierClients: make(map[string]transport.Client),
	}
	router.httpClient = transport.NewRoutedHTTPClient(router)
	if autoUpdateRuleFiles {
		go updater.StartUpdateCron(router.updateRouting)
	}
	return router
}

func (c *client) DialTCP(ctx context.Context, addr *transport.SocketAddr) (net.Conn, error) {
	// Use the direct policy if no routing is configured.
	policy := conf.DirectPolicy
	if c.routing != nil {
		policy = c.match(addr)
		if policy == conf.FinalPolicy || policy == "" {
			policy = c.routing.Final
		}
	}

	var nextClient transport.Client
	switch policy {
	case conf.DirectPolicy:
		nextClient = direct.Client
	case conf.RejectPolicy:
		nextClient = reject.Client
	default:
		var err error
		nextClient, err = c.getCarrierClient(policy)
		if err != nil {
			return nil, err
		}
		// The router reaches only outbounds over a transport. A policy can name
		// an outbound only if routing is configured, so c.routing is not nil
		// here.
		policy = fmt.Sprintf("%v (over %v)", policy, c.routing.Transport.Protocol())
	}
	log.Info("routing",
		contextutil.SourceTag, ctx.Value(contextutil.SourceTag),
		contextutil.InboundTag, ctx.Value(contextutil.InboundTag),
		contextutil.AccessTag, addr.String(),
		contextutil.PolicyTag, cmp.Or[any](ctx.Value(contextutil.PolicyTag), policy))
	return nextClient.DialTCP(ctx, addr)
}

// match returns the policy of the first rule that matches addr, or "" if no
// rule matches.
func (c *client) match(addr *transport.SocketAddr) string {
	c.routingRWMutex.RLock()
	defer c.routingRWMutex.RUnlock()
	switch addr.AddrType {
	case transport.IPv4, transport.IPv6:
		for _, rule := range c.routing.Rules {
			if rule.Matcher.MatchIP(addr.IP) {
				return rule.Policy
			}
		}
	default:
		for _, rule := range c.routing.Rules {
			if rule.Matcher.MatchDomain(addr.Domain) {
				return rule.Policy
			}
		}
	}
	return ""
}

// getCarrierClient returns the cached carrier client for the given outbound. If
// the client is not in the cache, getCarrierClient builds it and caches it. The
// global TCP transport type does not change after configuration, so a cached
// client stays valid for the lifetime of the router.
func (c *client) getCarrierClient(outboundName string) (transport.Client, error) {
	c.carrierClientsMutex.Lock()
	defer c.carrierClientsMutex.Unlock()
	carrierClient, ok := c.carrierClients[outboundName]
	if ok {
		return carrierClient, nil
	}
	proxyNode := c.outbounds[outboundName]
	carrierClient, err := newCarrierClient(c.routing.Transport.TCP, proxyNode, c.tlsKeyLog)
	if err != nil {
		return nil, err
	}
	c.carrierClients[outboundName] = carrierClient
	return carrierClient, nil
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

func (c *client) updateRouting() {
	success, err := updater.UpdateRuleDBFile(c.ruleDBFilePath, c.httpClient)
	if err != nil {
		log.WarnWithError("fail to update rules database file", err)
		return
	}
	if !success {
		return
	}
	if c.routing == nil {
		return
	}

	// A read lock is not necessary, because this goroutine is the only one that
	// writes c.routing.Rules.
	newRules, err := c.routing.Rules.CopyWithNewRulesData(c.ruleDBFilePath)
	if err != nil {
		log.WarnWithError("fail to update rules' 'matcher'", err)
		return
	}

	c.routingRWMutex.Lock()
	c.routing.Rules = newRules
	c.routingRWMutex.Unlock()
	log.Info("update rules' files successfully")
}
