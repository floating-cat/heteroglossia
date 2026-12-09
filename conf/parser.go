package conf

import (
	"encoding/json/v2"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	libRule "github.com/floating-cat/heteroglossia/conf/rule"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/ioutil"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/nobl9/govy/pkg/govy"
	"github.com/nobl9/govy/pkg/rules"
)

// Parse parses and validates the config file at configFilePath. It loads the
// routing rules data from ruleDBFilePath. If ruleDBFilePath is empty, Parse
// does not load the rules data and does not validate the rules.
func Parse(configFilePath string, ruleDBFilePath string) (*Config, error) {
	bs, err := ioutil.ReadFile(configFilePath)
	if err != nil {
		return nil, err
	}

	config := &Config{}
	err = json.Unmarshal(bs, config, json.RejectUnknownMembers(true))
	if err != nil {
		return nil, errors.Newf("fail to parse %v: %w", configFilePath, err)
	}

	// Validate the config first, because setupRulesData needs a "match" in each
	// rule.
	err = validate(config)
	if err == nil && config.Routing != nil && ruleDBFilePath != "" {
		err = config.Routing.Rules.setupRulesData(ruleDBFilePath)
		if err != nil {
			err = errors.Newf("'routing': %v", err)
		}
	}
	if err != nil {
		return nil, errors.Newf("fail to parse the config file %v: %.0w", configFilePath, err)
	}

	resolveAllFilePathsToConfigFolder(config, filepath.Dir(configFilePath))
	return config, nil
}

func validate(config *Config) error {
	var hostRule = govy.NewRule(func(host string) error {
		if netutil.IsIPOrHostname(host) {
			return nil
		}
		return govy.NewRuleError("must be a valid IP address or a hostname that follows RFC 1123", "host_invalid")
	})
	var portRule = rules.GTE[uint16](1)

	var httpSOCKSValidator = govy.New(
		govy.For(func(h HTTPSOCKS) string { return h.ListenHost }).
			WithName("listen-host").
			OmitEmpty().
			Rules(hostRule),
		govy.For(func(h HTTPSOCKS) uint16 { return h.Port }).
			WithName("port").
			Rules(portRule),
	)

	var hgValidator = govy.New(
		govy.For(func(h Hg) string { return h.ListenHost }).
			WithName("listen-host").
			OmitEmpty().
			Rules(hostRule),
		govy.For(func(h Hg) string { return h.Host }).
			WithName("host").
			Required().
			Rules(hostRule),
		govy.ForPointer(func(h Hg) *Password { return h.Password }).
			WithName("password").
			Required(),
		govy.ForPointer(func(h Hg) *uint16 { return h.TCPPort }).
			WithName("tcp-port").
			Rules(portRule),
		govy.For(func(h Hg) uint16 { return h.TLSPort }).
			WithName("tls-port").
			Rules(portRule),
		govy.For(func(h Hg) uint16 { return h.QUICPort }).
			WithName("quic-port").
			Rules(portRule),
	)

	var inboundsValidator = govy.New(
		govy.For(govy.GetSelf[Inbounds]()).
			Rules(govy.NewRule(func(i Inbounds) error {
				if i.HTTPSOCKS == nil && i.Hg == nil {
					return govy.NewRuleError(
						`at least one of "http-socks" or "hg" must be configured`, "inbound_required")
				}
				return nil
			})),
		govy.ForPointer(func(i Inbounds) *HTTPSOCKS { return i.HTTPSOCKS }).
			WithName("http-socks").
			Include(httpSOCKSValidator),
		govy.ForPointer(func(i Inbounds) *Hg { return i.Hg }).
			WithName("hg").
			Include(hgValidator),
	)

	var proxyNodeValidator = govy.New(
		govy.For(func(n *ProxyNode) string { return n.Host }).
			WithName("host").
			Required().
			Rules(hostRule),
		govy.ForPointer(func(n *ProxyNode) *Password { return n.Password }).
			WithName("password").
			Required(),
		govy.ForPointer(func(n *ProxyNode) *uint16 { return n.TCPPort }).
			WithName("tcp-port").
			Rules(portRule),
		govy.For(func(n *ProxyNode) uint16 { return n.TLSPort }).
			WithName("tls-port").
			Rules(portRule),
		govy.For(func(n *ProxyNode) uint16 { return n.QUICPort }).
			WithName("quic-port").
			Rules(portRule),
	).When(func(t *ProxyNode) bool {
		return t != nil
	})

	var transportValidator = govy.New(
		govy.For(func(t Transport) TCPTransport { return t.TCP }).
			WithName("tcp").
			Required().
			Rules(
				rules.OneOf(tcpTransportNames()...),
				govy.NewRule(func(tcp TCPTransport) error {
					switch tcp {
					// It is not necessary to validate TLSPort and QUICPort for
					// other protocols, because they have default values.
					case ShadowsocksTransport, ShadowsocksTransportAlias:
						for name, proxyNode := range config.Outbounds {
							if proxyNode == nil {
								// nonNullValueOutboundsRules already reports a
								// null value.
								continue
							}
							if proxyNode.TCPPort == nil {
								return govy.NewRuleError(fmt.Sprintf(
									`requires each outbound to define a "tcp-port" for %q protocol, `+
										"but 'outbounds.%v' doesn't have one", tcp, name),
									"outbound_tcp_port_required")
							}
						}
					}
					return nil
				}),
			),
	)

	quotedOutboundNames := make([]string, 0, len(config.Outbounds))
	for _, name := range slices.Sorted(maps.Keys(config.Outbounds)) {
		quotedOutboundNames = append(quotedOutboundNames, strconv.Quote(name))
	}
	outboundNames := strings.Join(quotedOutboundNames, " ")
	var ruleValidator = govy.New(
		govy.For(func(r Rule) *libRule.Matcher { return r.Matcher }).
			WithName("match").
			Required(),
		govy.For(func(r Rule) string { return r.Policy }).
			WithName("policy").
			Required().
			Rules(govy.NewRule(func(policy string) error {
				if policy == DirectPolicy || policy == RejectPolicy || policy == FinalPolicy {
					return nil
				}
				if _, ok := config.Outbounds[policy]; !ok {
					return govy.NewRuleError(fmt.Sprintf(
						"must be %q, %q, %q or an outbound name (%v)",
						DirectPolicy, RejectPolicy, FinalPolicy, outboundNames),
						"rule_policy_invalid")
				}
				return nil
			})),
	)

	var routingValidator = govy.New(
		govy.For(func(r Routing) Transport { return r.Transport }).
			WithName("transport").
			Include(transportValidator),
		govy.ForSlice(func(r Routing) Rules { return r.Rules }).
			WithName("rules").
			IncludeForEach(ruleValidator),
		govy.For(func(r Routing) string { return r.Final }).
			WithName("final").
			Rules(govy.NewRule(func(final string) error {
				if final == DirectPolicy || final == RejectPolicy {
					return nil
				}
				if _, ok := config.Outbounds[final]; !ok {
					return govy.NewRuleError(fmt.Sprintf(
						"must be %q, %q, or an outbound name (%v)",
						DirectPolicy, RejectPolicy, outboundNames),
						"final_invalid")
				}
				return nil
			})),
	)

	var miscValidator = govy.New(
		govy.For(func(m Misc) uint16 { return m.ProfilingPort }).
			WithName("profiling-port").
			When(func(m Misc) bool { return m.Profiling }).
			Rules(portRule),
	)

	var nonNullValueOutboundsRules = govy.For(govy.GetSelf[*Config]()).
		When(func(c *Config) bool { return c.Outbounds != nil }).
		Rules(govy.NewRule(func(c *Config) error {
			for name := range c.Outbounds {
				if c.Outbounds[name] == nil {
					return govy.NewRuleError(fmt.Sprintf("'outbounds.%v' must not be null", name),
						"outbound_non_null_value")
				}
			}
			return nil
		}))

	var configValidator = govy.New(
		govy.For(func(c *Config) Inbounds { return c.Inbounds }).
			WithName("inbounds").
			Include(inboundsValidator),
		govy.ForMap(func(c *Config) map[string]*ProxyNode { return c.Outbounds }).
			WithName("outbounds").
			// The router applies these policies itself, so it cannot reach an
			// outbound that has one of these names.
			RulesForKeys(rules.NotOneOf(DirectPolicy, RejectPolicy, FinalPolicy).
				WithMessagef("must not be %q, %q or %q, which are built-in policies",
					DirectPolicy, RejectPolicy, FinalPolicy)).
			IncludeForValues(proxyNodeValidator),
		govy.ForPointer(func(c *Config) *Routing { return c.Routing }).
			WithName("routing").
			Include(routingValidator),
		govy.For(func(c *Config) Misc { return c.Misc }).
			WithName("misc").
			Include(miscValidator),
		nonNullValueOutboundsRules,
	)

	err := configValidator.Validate(config)
	return errors.WithStack(err)
}

func resolveAllFilePathsToConfigFolder(config *Config, configFileFolder string) {
	hg := config.Inbounds.Hg
	if hg != nil {
		tlsCertKeyPair := hg.TLSCertKeyPair
		if tlsCertKeyPair != nil {
			tlsCertKeyPair.CertFile = joinIfRelative(configFileFolder, tlsCertKeyPair.CertFile)
			tlsCertKeyPair.KeyFile = joinIfRelative(configFileFolder, tlsCertKeyPair.KeyFile)
		}
		if hg.TLSBadAuthFallbackSiteDir != "" {
			hg.TLSBadAuthFallbackSiteDir = joinIfRelative(configFileFolder, hg.TLSBadAuthFallbackSiteDir)
		}
	}
	for _, v := range config.Outbounds {
		if v.TLSCustomCertFile != "" {
			v.TLSCustomCertFile = joinIfRelative(configFileFolder, v.TLSCustomCertFile)
		}
	}
}

func joinIfRelative(basePath string, relativePath string) string {
	if filepath.IsAbs(relativePath) {
		return relativePath
	}
	return filepath.Join(basePath, relativePath)
}

// tcpTransportNames returns each name and alias in TCPTransports.
func tcpTransportNames() []TCPTransport {
	names := make([]TCPTransport, 0, 2*len(TCPTransports))
	for _, transport := range TCPTransports {
		names = append(names, transport.Name, transport.Alias)
	}
	return names
}
